//! `veasna-cli`: a command-line Veasna Messenger Lite client, for tests and scripting.
//!
//! The database key is kept in `<data>/db.key` (or given as `VEASNA_DB_KEY`, 64 hex). Real apps
//! keep it in the OS keychain instead (ARCHITECTURE.md §4).

use clap::{Parser, Subcommand};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, BufReader};
use veasna_core::net::{NetConfig, Node};
use veasna_core::{Contact, Core, Event, Store};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "veasna-cli", version, about = "Veasna Messenger Lite on the command line")]
struct Cli {
    /// Folder for this account's database and key.
    #[arg(long, default_value = "veasna-data", global = true)]
    data: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new account.
    Init {
        #[arg(long)]
        name: String,
    },
    /// Restore an account from its 24 words (read from standard input).
    Restore {
        #[arg(long)]
        name: String,
    },
    /// Show the 24 words. Anyone who sees them can be you.
    Phrase,
    /// Go online and chat. Type `help` once it runs.
    Run {
        /// A relay to use (repeat for more). None: LAN and direct addresses only.
        #[arg(long = "relay")]
        relays: Vec<String>,
        /// UDP port for QUIC (0 = any).
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Don't send or listen for LAN beacons.
        #[arg(long)]
        no_beacon: bool,
    },
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn db_key(data: &Path, create: bool) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut k = Zeroizing::new([0u8; 32]);
    if let Ok(h) = std::env::var("VEASNA_DB_KEY") {
        hex::decode_to_slice(h.trim(), k.as_mut()).map_err(|_| "VEASNA_DB_KEY must be 64 hex characters")?;
        return Ok(k);
    }
    let path = data.join("db.key");
    match std::fs::read(&path) {
        Ok(b) if b.len() == 32 => {
            k.copy_from_slice(&b);
            Ok(k)
        }
        Ok(_) => Err(format!("{} is damaged", path.display())),
        Err(_) if create => {
            use rand_core::{OsRng, RngCore};
            OsRng.fill_bytes(k.as_mut());
            std::fs::create_dir_all(data).map_err(|e| e.to_string())?;
            write_private(&path, k.as_ref()).map_err(|e| e.to_string())?;
            Ok(k)
        }
        Err(_) => Err(format!("no account in {}: run `veasna-cli init` first", data.display())),
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)?.write_all(bytes)
}

fn store(data: &Path, create: bool) -> Result<Store, String> {
    let key = db_key(data, create)?;
    let path = data.join("account.db");
    Store::open(&path.to_string_lossy(), &key).map_err(|e| e.to_string())
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    if let Err(e) = run(cli).await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    match cli.cmd {
        Cmd::Init { name } => {
            let core = Core::create(store(&cli.data, true)?, &name, now()).map_err(|e| e.to_string())?;
            println!("Account created for {name}.");
            println!("Fingerprint: {}", core.fingerprint());
            println!("Back up your 24 words now: veasna-cli --data {} phrase", cli.data.display());
        }
        Cmd::Restore { name } => {
            let mut phrase = Zeroizing::new(String::new());
            std::io::stdin().read_line(&mut phrase).map_err(|e| e.to_string())?;
            let core =
                Core::restore(store(&cli.data, true)?, &phrase, &name, now()).map_err(|e| e.to_string())?;
            println!("Restored. Fingerprint: {}", core.fingerprint());
        }
        Cmd::Phrase => {
            let core = Core::load(store(&cli.data, false)?).map_err(|e| e.to_string())?;
            println!("{}", core.phrase().as_str());
        }
        Cmd::Run { relays, port, no_beacon } => {
            let core = Core::load(store(&cli.data, false)?).map_err(|e| e.to_string())?;
            let relays = relays
                .iter()
                .map(|r| r.parse().map_err(|e| format!("relay {r}: {e}")))
                .collect::<Result<Vec<_>, _>>()?;
            let cfg = NetConfig {
                relays,
                bind: Some(([0, 0, 0, 0], port).into()),
                app: format!("veasna-cli {}", env!("CARGO_PKG_VERSION")),
                beacon: !no_beacon,
                device_name: "Veasna Lite (command line)".into(),
            };
            let node = Node::start(core, cfg).await.map_err(|e| e.to_string())?;
            repl(node).await;
        }
    }
    Ok(())
}

const HELP: &str = "\
commands:
  link                    show your contact link
  add <link> [note]       add someone and send a contact request
  contacts                list contacts and requests (numbered)
  accept <n>              accept request number n
  send <n> <text>         send a message
  chat <n>                show the last messages with n
  peer <device> <ip:port> tell the app where a device is (when the beacon can't)
  waiting                 messages not yet delivered, per device
  whoami                  your name, fingerprint, root key and device
  quit";

fn pick(node: &Node, which: &str) -> Option<Contact> {
    let list = node.core().contacts().ok()?;
    if let Ok(i) = which.parse::<usize>() {
        return list.into_iter().nth(i.checked_sub(1)?);
    }
    list.into_iter().find(|c| c.root_hex.starts_with(which))
}

fn root_of(c: &Contact) -> Option<[u8; 32]> {
    let mut r = [0u8; 32];
    hex::decode_to_slice(&c.root_hex, &mut r).ok()?;
    Some(r)
}

async fn repl(node: Arc<Node>) {
    let mut events = node.subscribe();
    let n2 = node.clone();
    tokio::spawn(async move {
        while let Ok(ev) = events.recv().await {
            match ev {
                Event::ContactRequest { name, note, .. } => {
                    println!("* contact request from {name}: {note} (see `contacts`)")
                }
                Event::ContactAccepted { root_hex } => println!("* {} accepted your request", &root_hex[..8]),
                Event::MessageAdded { contact_hex, message_id } => {
                    let mut root = [0u8; 32];
                    // Several can arrive in one push: show the one this event is about.
                    if hex::decode_to_slice(&contact_hex, &mut root).is_ok()
                        && let Some(m) = n2
                            .core()
                            .messages(&root, 50)
                            .ok()
                            .and_then(|list| list.into_iter().find(|m| m.id == message_id))
                        && !m.outgoing
                    {
                        println!("< [{}] {}", &contact_hex[..8], m.text);
                    }
                }
                _ => {}
            }
        }
    });
    let (name, fp) = {
        let c = node.core();
        (c.name().to_owned(), c.fingerprint())
    };
    println!("online as {name} ({fp}). Type `help`.");
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let line = line.trim();
        let (cmd, rest) = line.split_once(' ').unwrap_or((line, ""));
        let out: Result<(), String> = (|| {
            match cmd {
                "" => {}
                "help" => println!("{HELP}"),
                "quit" | "exit" => std::process::exit(0),
                "waiting" => match node.core().due(i64::MAX / 2) {
                    Ok(list) if list.is_empty() => println!("nothing waiting to go out"),
                    Ok(list) => {
                        for o in list {
                            println!(
                                "{} message(s) waiting for device {} of {}",
                                o.envelopes.len(),
                                &hex::encode(o.device_sign_pub)[..8],
                                &hex::encode(o.root)[..8]
                            );
                        }
                    }
                    Err(e) => println!("error: {e}"),
                },
                "whoami" => {
                    let c = node.core();
                    println!(
                        "{} · fingerprint {} · root {} · device {}",
                        c.name(),
                        c.fingerprint(),
                        hex::encode(c.root()),
                        hex::encode(c.cert().device_sign_pub)
                    );
                }
                "link" => {
                    let relay = node.addr().addrs.iter().find_map(|a| match a {
                        iroh::TransportAddr::Relay(u) => Some(u.to_string()),
                        _ => None,
                    });
                    println!(
                        "{}",
                        node.core()
                            .card_link(relay.as_deref().unwrap_or(""), &[], now())
                            .map_err(|e| e.to_string())?
                    );
                }
                "add" => {
                    let (link, note) = rest.split_once(' ').unwrap_or((rest, ""));
                    let root = node.core().add_contact(link, note, now()).map_err(|e| e.to_string())?;
                    node.kick();
                    println!("request sent to {}", &hex::encode(root)[..8]);
                }
                "contacts" => {
                    for (i, c) in node.core().contacts().map_err(|e| e.to_string())?.iter().enumerate() {
                        let note = if c.note.is_empty() { String::new() } else { format!(" \"{}\"", c.note) };
                        println!(
                            "{:>2}. {} [{}] {:?}{note}  safety {}",
                            i + 1,
                            c.name,
                            &c.root_hex[..8],
                            c.state,
                            c.safety_number
                        );
                    }
                }
                "accept" => {
                    let c = pick(&node, rest).ok_or("no such contact")?;
                    node.core()
                        .accept_contact(&root_of(&c).ok_or("bad id")?, now())
                        .map_err(|e| e.to_string())?;
                    node.kick();
                    println!("accepted {}", c.name);
                }
                "send" => {
                    let (who, text) = rest.split_once(' ').ok_or("usage: send <n> <text>")?;
                    let c = pick(&node, who).ok_or("no such contact")?;
                    node.core()
                        .send_text(&root_of(&c).ok_or("bad id")?, text, None, now())
                        .map_err(|e| e.to_string())?;
                    node.kick();
                }
                "chat" => {
                    let c = pick(&node, rest).ok_or("no such contact")?;
                    for m in
                        node.core().messages(&root_of(&c).ok_or("bad id")?, 30).map_err(|e| e.to_string())?
                    {
                        let who = if m.outgoing { "me" } else { c.name.as_str() };
                        let tick = if m.outgoing && m.delivered { " ✓" } else { "" };
                        println!("{who}: {}{tick}", if m.deleted { "(deleted)" } else { &m.text });
                    }
                }
                "peer" => {
                    let (dev, addr) = rest.split_once(' ').ok_or("usage: peer <device hex> <ip:port>")?;
                    let mut d = [0u8; 32];
                    hex::decode_to_slice(dev, &mut d).map_err(|_| "device must be 64 hex")?;
                    let sa: std::net::SocketAddr = addr.parse().map_err(|_| "bad address")?;
                    node.add_addr(&d, iroh::TransportAddr::Ip(sa));
                    node.core().wake(&d).map_err(|e| e.to_string())?;
                    node.kick();
                }
                other => println!("unknown command `{other}`; type `help`"),
            }
            Ok(())
        })();
        if let Err(e) = out {
            println!("! {e}");
        }
    }
}
