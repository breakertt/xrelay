mod bpf;
mod client;
mod dedup;
mod delivery;
mod hedge;
mod multipath;
mod net;
mod order;
mod policy;
mod protocol;
mod relay;
mod relay_protocol;
mod resolver;
mod server;
mod wire;

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::{net::SocketAddr, path::PathBuf};

static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
extern "C" fn stop(_: i32) {
    STOP.store(true, std::sync::atomic::Ordering::Relaxed);
}
pub(crate) fn stopping() -> bool {
    STOP.load(std::sync::atomic::Ordering::Relaxed)
}
fn budget_default() -> usize {
    1400
}
fn default_lanes_per_entry() -> usize {
    2
}

fn enabled() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupConfig {
    name: String,
    entries: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    key_file: PathBuf,
    relay_key_file: PathBuf,
    #[serde(skip)]
    relay_key: [u8; 32],
    listen: SocketAddr,
    groups: Vec<GroupConfig>,
    #[serde(default)]
    max_active_groups: Option<usize>,
    #[serde(default = "enabled")]
    deduplicate: bool,
    #[serde(skip)]
    targets: Vec<(usize, SocketAddr)>,
    #[serde(skip)]
    entry_groups: Vec<u8>,
    #[serde(default = "budget_default")]
    budget: usize,
    #[serde(default)]
    prefer_full_mtu: bool,
    #[serde(default = "default_lanes_per_entry")]
    max_lanes_per_entry: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "enabled")]
    deduplicate: bool,
    key_file: PathBuf,
    listen: Vec<SocketAddr>,
    upstream: SocketAddr,
    #[serde(default = "budget_default")]
    budget: usize,
}
impl ClientConfig {
    fn prepare(&mut self) -> Result<()> {
        anyhow::ensure!(
            (1..=protocol::MAX_GROUPS).contains(&self.groups.len()),
            "configure 1..{} machine groups",
            protocol::MAX_GROUPS
        );
        anyhow::ensure!(
            (1..=client::MAX_LANES).contains(&self.max_lanes_per_entry),
            "max_lanes_per_entry must be 1..{}",
            client::MAX_LANES
        );
        anyhow::ensure!(
            self.max_active_groups
                .is_none_or(|n| n > 0 && n <= self.groups.len()),
            "max_active_groups exceeds the configured group count"
        );
        let mut names = std::collections::HashSet::new();
        self.entry_groups.clear();
        for (id, group) in self.groups.iter().enumerate() {
            anyhow::ensure!(
                !group.name.is_empty() && group.name.len() <= 64 && names.insert(&group.name),
                "group names must be unique and contain 1..64 bytes"
            );
            anyhow::ensure!(!group.entries.is_empty(), "each group requires an entry");
            self.entry_groups
                .extend(std::iter::repeat_n(id as u8, group.entries.len()));
        }
        anyhow::ensure!(
            self.entry_groups.len() <= client::MAX_LANES,
            "configure at most {} entries",
            client::MAX_LANES
        );
        Ok(())
    }
}

fn read_key(path: &std::path::Path) -> Result<[u8; 32]> {
    std::fs::read(path)
        .with_context(|| format!("read key file {}", path.display()))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("{} must contain exactly 32 bytes", path.display()))
}
fn check_budget(budget: usize) -> Result<()> {
    anyhow::ensure!(
        (1280..=protocol::MAX_PAYLOAD).contains(&budget),
        "budget must be 1280..{} bytes",
        protocol::MAX_PAYLOAD
    );
    Ok(())
}
fn main() -> Result<()> {
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        bail!("usage: xrelay client|server|relay CONFIG.json");
    }
    let contents = std::fs::read(&args[2]).context("read configuration")?;
    match args[1].as_str() {
        "client" => {
            let mut c: ClientConfig = serde_json::from_slice(&contents)?;
            check_budget(c.budget)?;
            c.prepare()?;
            c.relay_key = read_key(&c.relay_key_file)?;
            let key = protocol::Codec::new(&read_key(&c.key_file)?);
            client::run(c, key)
        }
        "relay" => relay::run(serde_json::from_slice(&contents)?),
        "server" => {
            let c: ServerConfig = serde_json::from_slice(&contents)?;
            check_budget(c.budget)?;
            anyhow::ensure!(
                !c.listen.is_empty() && c.listen.len() <= 8,
                "configure 1..8 listeners"
            );
            let key = protocol::Codec::new(&read_key(&c.key_file)?);
            server::run(c, key)
        }
        _ => bail!("usage: xrelay client|server|relay CONFIG.json"),
    }
}

#[cfg(test)]
mod config_tests {
    use super::*;
    #[test]
    fn production_requires_relay_credentials_and_rejects_legacy_modes() {
        let base = serde_json::json!({"key_file":"/test/key", "listen":"127.0.0.1:7000",
            "groups":[{"name":"a", "entries":["relay.example:443"]}]});
        assert!(
            serde_json::from_value::<ClientConfig>(base.clone()).is_err(),
            "unauthenticated production path accepted"
        );
        let mut legacy = base;
        legacy["relay_key_file"] = "/test/relay-key".into();
        legacy["mode"] = "single".into();
        assert!(
            serde_json::from_value::<ClientConfig>(legacy).is_err(),
            "legacy mode accepted"
        );
    }
    #[test]
    fn hostnames_are_public_entries() {
        let config = serde_json::from_value::<ClientConfig>(serde_json::json!({
            "key_file":"/test/key", "relay_key_file":"/test/relay-key", "listen":"127.0.0.1:7000",
            "groups":[{"name":"machine-a", "entries":["relay.example.net:443"]}]
        }));
        assert!(config.is_ok(), "hostname rejected");
    }
    #[test]
    fn machine_groups_are_the_public_default() {
        let config = serde_json::from_value::<ClientConfig>(serde_json::json!({
            "key_file":"/test/key", "relay_key_file":"/test/relay-key", "listen":"127.0.0.1:7000",
            "groups":[{"name":"machine-a", "entries":["127.0.0.1:443", "[::1]:443"]}]
        }));
        assert!(config.is_ok(), "group configuration was rejected");
    }
}
