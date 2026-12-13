use crate::{
    bpf::{self, Dataplane, Tuple},
    net,
    relay_protocol::{Destination, RelayServer, RelayTuple},
    resolver::Resolver,
};
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr, UdpSocket},
    path::PathBuf,
    process::Command,
    time::{Duration, Instant},
};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    key_file: PathBuf,
    object: PathBuf,
    pin_directory: PathBuf,
    #[serde(default = "runtime_directory")]
    runtime_directory: PathBuf,
    interfaces: Vec<String>,
    endpoints: Vec<Endpoint>,
    quota_command: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    listen: SocketAddr,
    #[serde(default)]
    source: Option<IpAddr>,
    upstream: String,
}
struct Bound {
    forward: Tuple,
    reverse: Tuple,
    socket: UdpSocket,
    source: net::Local,
    destination: SocketAddr,
    epoch: u64,
    expires: Instant,
}
struct Listener {
    socket: UdpSocket,
    auth: RelayServer,
    config: Endpoint,
    destination: Option<(SocketAddr, u64)>,
    epoch: u64,
    draining: HashMap<u64, (Instant, u64)>,
    bindings: HashMap<RelayTuple, Bound>,
}
impl Listener {
    fn accept(&mut self, addresses: &[SocketAddr], now: Instant) {
        let available: Vec<_> = addresses
            .iter()
            .copied()
            .filter(|a| a.is_ipv4() == self.config.listen.is_ipv4() && a.port() != 0)
            .collect();
        if self
            .destination
            .is_some_and(|(a, _)| available.contains(&a))
        {
            return;
        }
        let address = available.first().copied();
        if self.destination.is_none() && address.is_none() {
            return;
        }
        if let Some((_, old)) = self.destination.take() {
            self.draining.entry(old).or_insert((
                now + Duration::from_secs(60),
                bpf::monotonic_ns() / 1_000_000 + 60000,
            ));
        }
        self.epoch += 1;
        let epoch = self.epoch;
        self.destination = address.map(|address| (address, epoch));
        net::log(
            serde_json::json!({"event":"relay_dns","upstream":self.config.upstream,"address":address,"epoch":epoch}),
        );
    }
    fn binding_destination(&self, client: RelayTuple, now: Instant) -> Result<(SocketAddr, u64)> {
        let destination = self
            .bindings
            .get(&client)
            .map(|b| (b.destination, b.epoch))
            .or(self.destination)
            .context("no resolved landing")?;
        ensure!(
            self.draining
                .get(&destination.1)
                .is_none_or(|(until, _)| now < *until),
            "destination drained"
        );
        Ok(destination)
    }
    fn install(
        &mut self,
        dp: &Dataplane,
        client: RelayTuple,
        assigned: &[net::Local],
        now: Instant,
    ) -> Result<Destination> {
        let (destination, epoch) = self.binding_destination(client, now)?;
        ensure!(
            net::Local {
                ip: client.local.ip(),
                interface: client.interface
            }
            .present(assigned),
            "local destination disappeared"
        );
        ensure!(
            self.bindings.len() < 4096 || self.bindings.contains_key(&client),
            "binding capacity"
        );
        let drain = self.draining.get(&epoch).copied();
        let expires = drain.map_or(now + Duration::from_secs(60), |(until, _)| {
            until.min(now + Duration::from_secs(60))
        });
        let bound = if let Some(old) = self.bindings.get(&client) {
            ensure!(assigned.contains(&old.source), "NAT source disappeared");
            Bound {
                socket: old.socket.try_clone()?,
                forward: old.forward,
                reverse: old.reverse,
                source: old.source,
                destination,
                epoch,
                expires,
            }
        } else {
            let source = match self.config.source {
                Some(ip) => ip,
                None => net::connected(destination)?.local_addr()?.ip(),
            };
            let source = *assigned
                .iter()
                .find(|a| a.ip == source)
                .context("NAT source is not assigned on a configured interface")?;
            // Let Linux honor the host's ephemeral range and reserved ports.
            let socket = net::socket(SocketAddr::new(source.ip, 0)).context("reserve NAT port")?;
            let reverse = Tuple::reverse(destination, socket.local_addr()?);
            // Resolve neighbour state before the first redirected packet.
            let _ = socket.send_to(&[], destination);
            Bound {
                socket,
                forward: Tuple::forward(client.peer, client.local, client.interface),
                reverse,
                source,
                destination,
                epoch,
                expires,
            }
        };
        dp.install(
            &bound.forward,
            &bound.reverse,
            bpf::monotonic_ns() + expires.duration_since(now).as_nanos() as u64,
        )?;
        net::log(
            serde_json::json!({"event":"relay_binding","client":client.peer,"local":client.local,"landing":destination,"epoch":epoch,"nat":bound.socket.local_addr()?}),
        );
        self.bindings.insert(client, bound);
        Ok(Destination(
            self.epoch,
            destination,
            drain.map(|(until, absolute)| {
                (
                    absolute,
                    until.saturating_duration_since(now).as_millis().min(60000) as u32,
                )
            }),
        ))
    }
    fn expire(&mut self, dp: &Dataplane, assigned: &[net::Local], now: Instant) {
        self.bindings.retain(|tuple, bound| {
            let live = bound.expires > now
                && self
                    .draining
                    .get(&bound.epoch)
                    .is_none_or(|(until, _)| *until > now)
                && assigned.contains(&bound.source)
                && net::Local {
                    ip: tuple.local.ip(),
                    interface: tuple.interface,
                }
                .present(assigned);
            if !live {
                dp.remove(&bound.forward);
                dp.remove(&bound.reverse);
                self.auth.invalidate(*tuple);
            }
            live
        });
        self.draining.retain(|epoch, (until, _)| {
            *until > now || self.bindings.values().any(|b| b.epoch == *epoch)
        });
    }
}
fn listener_addresses(listeners: &[Listener], assigned: &[net::Local]) -> Vec<SocketAddr> {
    let mut result = vec![];
    for listener in listeners {
        let listen = listener.config.listen;
        for address in assigned {
            if listen.is_ipv4() == address.ip.is_ipv4()
                && (listen.ip().is_unspecified() || listen.ip() == address.ip)
            {
                result.push(SocketAddr::new(address.ip, listen.port()));
            }
        }
    }
    result.sort_unstable();
    result.dedup();
    result
}
fn runtime_directory() -> PathBuf {
    "/run/xrelay-relay".into()
}
pub fn cleanup(config: Config) -> Result<()> {
    let _owner = bpf::Owner::acquire(&config.runtime_directory, &config.pin_directory)?;
    Ok(())
}
pub fn run(config: Config) -> Result<()> {
    ensure!(
        !config.quota_command.is_empty(),
        "quota_command is required; failure closes the relay"
    );
    ensure!(
        !config.endpoints.is_empty() && config.endpoints.len() <= 8,
        "configure 1..8 endpoints"
    );
    let owner = bpf::Owner::acquire(&config.runtime_directory, &config.pin_directory)?;
    let key = crate::read_key(&config.key_file)?;
    let names: Vec<_> = config
        .endpoints
        .iter()
        .map(|e| e.upstream.clone())
        .collect();
    let mut resolver = Resolver::new(&names);
    let mut listeners = vec![];
    for endpoint in config.endpoints {
        ensure!(
            endpoint.listen.port() != 0,
            "relay listen port must be nonzero"
        );
        ensure!(
            endpoint.upstream.rsplit_once(':').is_some_and(
                |(host, port)| !host.is_empty() && port.parse::<u16>().is_ok_and(|p| p != 0)
            ),
            "relay upstream requires a host and a nonzero UDP port"
        );
        ensure!(
            endpoint
                .source
                .is_none_or(|source| endpoint.listen.is_ipv4() == source.is_ipv4()
                    && !source.is_unspecified()),
            "same-family assigned NAT source required"
        );
        let socket = net::socket(endpoint.listen)?;
        listeners.push(Listener {
            socket,
            auth: RelayServer::new(&key),
            config: endpoint,
            destination: None,
            epoch: 0,
            draining: HashMap::new(),
            bindings: HashMap::new(),
        });
    }
    let mut assigned = net::addresses(&config.interfaces)?;
    let mut addresses = listener_addresses(&listeners, &assigned);
    let dp = Dataplane::load(
        &config.object,
        &config.pin_directory,
        &config.interfaces,
        &addresses,
        owner,
    )?;
    let mut next_gate = Instant::now();
    let mut next_addresses = Instant::now();
    let mut next_stats = Instant::now();
    let mut packet = [0; 65535];
    let mut allowed = false;
    let mut gate_until = Instant::now();
    while !crate::stopping() {
        let now = Instant::now();
        if now >= next_gate {
            allowed = Command::new("timeout")
                .args(["--signal=KILL", "2"])
                .args(&config.quota_command)
                .status()
                .is_ok_and(|s| s.success());
            dp.allow(allowed)?;
            gate_until = if allowed {
                Instant::now() + Duration::from_secs(2)
            } else {
                Instant::now()
            };
            next_gate = Instant::now() + Duration::from_secs(1);
        }
        resolver.poll();
        if now >= next_addresses {
            assigned = net::addresses(&config.interfaces)?;
            let current = listener_addresses(&listeners, &assigned);
            dp.listeners(&addresses, &current)?;
            addresses = current;
            next_addresses = now + Duration::from_millis(100);
        }
        for (entry, listener) in listeners.iter_mut().enumerate() {
            listener.accept(&resolver.answers.addresses[entry], now);
            listener.expire(&dp, &assigned, now);
            for _ in 0..64 {
                let (size, source, local) = match net::receive(&listener.socket, &mut packet) {
                    Ok(v) => v,
                    Err(e) if net::receive_error(&e) => break,
                    Err(e) => return Err(e.into()),
                };
                if size > crate::protocol::MAX_PAYLOAD
                    || !allowed
                    || Instant::now() >= gate_until
                    || !local.present(&assigned)
                {
                    continue;
                }
                let tuple = RelayTuple {
                    peer: source,
                    local: SocketAddr::new(local.ip, listener.config.listen.port()),
                    interface: local.interface,
                };
                if !listener.auth.authentic(&packet[..size]) {
                    if let Some(bound) = listener.bindings.get(&tuple) {
                        if bound.expires > Instant::now() && Instant::now() < gate_until {
                            let _ = bound.socket.send_to(&packet[..size], bound.destination);
                        }
                    }
                    continue;
                }
                let mut auth = std::mem::replace(&mut listener.auth, RelayServer::new(&key));
                let response = auth.handle_at(&packet[..size], tuple, now, |client| match listener
                    .install(&dp, client, &assigned, now)
                {
                    Ok(state) => Some(state),
                    Err(e) => {
                        eprintln!("binding rejected: {e:#}");
                        None
                    }
                });
                listener.auth = auth;
                if let Some((response, _)) = response {
                    let _ = net::send(&listener.socket, &response, source, local);
                }
            }
        }
        if now >= next_stats {
            let c = dp.counts()?;
            net::health(
                serde_json::json!({"role":"relay", "quota_gate":allowed && Instant::now() < gate_until,
                "active_lanes":listeners.iter().map(|l|l.bindings.len()).sum::<usize>(),
                "packets":c.packets,"denied":c.denied,"forwarding_errors":c.route_errors}),
            );
            net::log(
                serde_json::json!({"event":"relay_stats","allowed":allowed,"packets":c.packets,"wire_bytes":c.bytes,"denied":c.denied,"route_errors":c.route_errors}),
            );
            next_stats = now + Duration::from_secs(5);
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn listener() -> Listener {
        Listener {
            socket: net::socket("0.0.0.0:0".parse().unwrap()).unwrap(),
            auth: RelayServer::new(&[1; 32]),
            config: Endpoint {
                listen: "0.0.0.0:443".parse().unwrap(),
                source: None,
                upstream: "landing.example.net:443".into(),
            },
            destination: None,
            epoch: 0,
            draining: HashMap::new(),
            bindings: HashMap::new(),
        }
    }
    #[test]
    fn successful_family_withdrawal_starts_absolute_drain() {
        for (listen, own, other, source) in [
            ("0.0.0.0:443", "127.0.0.2:443", "[::1]:443", "127.0.0.1:0"),
            ("[::]:443", "[::1]:443", "127.0.0.2:443", "[::1]:0"),
        ] {
            let mut listener = listener();
            listener.config.listen = listen.parse().unwrap();
            let now = Instant::now();
            let own = own.parse().unwrap();
            let other = other.parse().unwrap();
            listener.accept(&[own, other], now);
            let socket = net::socket(source.parse().unwrap()).unwrap();
            let local = socket.local_addr().unwrap();
            let client = RelayTuple {
                peer: local,
                local: SocketAddr::new(local.ip(), 443),
                interface: 1,
            };
            let fresh = RelayTuple {
                peer: SocketAddr::new(local.ip(), local.port() + 1),
                ..client
            };
            listener.bindings.insert(
                client,
                Bound {
                    forward: Tuple::forward(client.peer, client.local, client.interface),
                    reverse: Tuple::reverse(own, local),
                    socket,
                    source: net::Local {
                        ip: local.ip(),
                        interface: 1,
                    },
                    destination: own,
                    epoch: 1,
                    expires: now + Duration::from_secs(120),
                },
            );
            listener.accept(&[other], now + Duration::from_secs(1));
            assert!(
                listener.destination.is_none(),
                "withdrawn family still accepts new tuples"
            );
            assert!(listener
                .binding_destination(fresh, now + Duration::from_secs(2))
                .is_err());
            let deadline = listener.draining[&1];
            assert_eq!(deadline.0, now + Duration::from_secs(61));
            for second in [2, 30, 59, 60] {
                listener.accept(&[other], now + Duration::from_secs(second));
                assert_eq!(listener.draining[&1], deadline);
                assert_eq!(
                    listener
                        .binding_destination(client, now + Duration::from_secs(second))
                        .unwrap(),
                    (own, 1)
                );
            }
            assert!(
                listener
                    .binding_destination(client, now + Duration::from_secs(61))
                    .is_err(),
                "renewal survived absolute drain"
            );
            listener.accept(&[own, other], now + Duration::from_secs(62));
            assert_eq!(
                listener.destination,
                Some((own, 3)),
                "recovery reused old epoch"
            );
            assert_eq!(
                listener
                    .binding_destination(fresh, now + Duration::from_secs(62))
                    .unwrap(),
                (own, 3)
            );
            assert!(
                listener
                    .binding_destination(client, now + Duration::from_secs(62))
                    .is_err(),
                "old tuple silently moved to recovered destination"
            );
        }
    }

    #[test]
    fn dns_order_keeps_destination() {
        let mut listener = listener();
        let now = Instant::now();
        let a = "127.0.0.2:443".parse().unwrap();
        let b = "127.0.0.3:443".parse().unwrap();
        listener.accept(&[a, b], now);
        listener.accept(&[b, a], now);
        assert_eq!(listener.destination, Some((a, 1)));
        listener.accept(&[b], now);
        let deadline = listener.draining[&1];
        listener.accept(&[b], now + Duration::from_secs(59));
        assert_eq!(listener.destination, Some((b, 2)));
        assert_eq!(listener.draining[&1], deadline);
        assert_eq!(deadline.0, now + Duration::from_secs(60));
    }
    #[test]
    fn listener_and_landing_ports_are_independent() {
        let mut alt = listener();
        alt.config.listen = "192.0.2.1:5443".parse().unwrap();
        let landing = "192.0.2.2:9443".parse().unwrap();
        alt.accept(&[landing], Instant::now());
        assert_eq!(alt.destination, Some((landing, 1)));
        let local = net::Local {
            ip: alt.config.listen.ip(),
            interface: 2,
        };
        let addresses = listener_addresses(&[listener(), alt], &[local]);
        assert_eq!(
            addresses.iter().map(SocketAddr::port).collect::<Vec<_>>(),
            [443, 5443]
        );
    }
    #[test]
    fn wildcard_bpf_listener_map_contains_only_assigned_interface_addresses() {
        let listener = listener();
        let local = net::Local {
            ip: "192.0.2.1".parse().unwrap(),
            interface: 2,
        };
        assert_eq!(
            listener_addresses(&[listener], &[local]),
            vec!["192.0.2.1:443".parse::<SocketAddr>().unwrap()]
        );
    }
}
