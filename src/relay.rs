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
const LEASE: Duration = Duration::from_secs(60);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    key_file: PathBuf,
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
    drain: Option<Instant>,
    expires: Instant,
}
struct Listener {
    socket: UdpSocket,
    auth: RelayServer,
    routes: Routes,
}
struct Routes {
    config: Endpoint,
    destination: Option<SocketAddr>,
    epoch: u64,
    bindings: HashMap<RelayTuple, Bound>,
}
impl Routes {
    fn new(config: Endpoint) -> Self {
        Self {
            config,
            destination: None,
            epoch: 0,
            bindings: HashMap::new(),
        }
    }

    fn accept(&mut self, addresses: &[SocketAddr], now: Instant) {
        if self.destination.is_some_and(|a| addresses.contains(&a)) {
            return;
        }
        let address = addresses
            .iter()
            .copied()
            .find(|a| a.is_ipv4() == self.config.listen.is_ipv4() && a.port() != 0);
        if address == self.destination {
            return;
        }
        // A binding never migrates. Renewals cannot extend its first drain deadline.
        for bound in self.bindings.values_mut() {
            bound.drain.get_or_insert(now + LEASE);
        }
        self.epoch += 1;
        self.destination = address;
        net::log(
            serde_json::json!({"event":"relay_dns","upstream":self.config.upstream,"address":address,"epoch":self.epoch}),
        );
    }

    fn install(
        &mut self,
        client: RelayTuple,
        assigned: &[net::Local],
        now: Instant,
        publish: impl FnOnce(&Tuple, &Tuple, u64) -> Result<()>,
    ) -> Result<Destination> {
        let full = self.bindings.len() >= 4096;
        let mut fresh = None;
        let bound = match self.bindings.get_mut(&client) {
            Some(bound) => bound,
            None => {
                ensure!(!full, "binding capacity");
                let destination = self.destination.context("no resolved landing")?;
                let ip = match self.config.source {
                    Some(ip) => ip,
                    None => net::connected(destination)?.local_addr()?.ip(),
                };
                let source = *assigned
                    .iter()
                    .find(|a| a.ip == ip)
                    .context("NAT source is not assigned on a configured interface")?;
                let socket = net::socket(SocketAddr::new(ip, 0)).context("reserve NAT port")?;
                let reverse = Tuple::reverse(destination, socket.local_addr()?);
                // Resolve neighbour state before the first redirected packet.
                let _ = socket.send_to(&[], destination);
                fresh.insert(Bound {
                    socket,
                    reverse,
                    source,
                    destination,
                    forward: Tuple::forward(client.peer, client.local, client.interface),
                    drain: None,
                    expires: now,
                })
            }
        };
        // poll has already checked local and NAT address ownership for this batch.
        let expires = bound.drain.unwrap_or(now + LEASE);
        ensure!(expires > now, "destination drained");
        let nat = bound.socket.local_addr()?;
        publish(
            &bound.forward,
            &bound.reverse,
            bpf::monotonic_ns() + expires.duration_since(now).as_nanos() as u64,
        )?;
        bound.expires = expires;
        let destination = bound.destination;
        let drain = bound.drain.map(|until| (until - now).as_millis() as u16);
        if let Some(bound) = fresh {
            self.bindings.insert(client, bound);
        }
        net::log(
            serde_json::json!({"event":"relay_binding","client":client.peer,"local":client.local,"landing":destination,"epoch":self.epoch,"nat":nat}),
        );
        Ok(Destination(self.epoch, drain))
    }
    fn expire(
        &mut self,
        dp: &mut Dataplane,
        auth: &mut RelayServer,
        assigned: &[net::Local],
        now: Instant,
    ) {
        self.bindings.retain(|tuple, bound| {
            let live = bound.expires > now
                && assigned.contains(&bound.source)
                && net::Local {
                    ip: tuple.local.ip(),
                    interface: tuple.interface,
                }
                .present(assigned);
            if !live {
                dp.remove(&bound.forward);
                dp.remove(&bound.reverse);
                auth.invalidate(*tuple);
            }
            live
        });
    }
}
impl Listener {
    fn open(endpoint: Endpoint, key: &[u8; 32]) -> Result<Self> {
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
        Ok(Self {
            socket,
            auth: RelayServer::new(key),
            routes: Routes::new(endpoint),
        })
    }

    fn poll(
        &mut self,
        dp: &mut Dataplane,
        assigned: &[net::Local],
        addresses: &[SocketAddr],
        packet: &mut [u8],
        gate_until: Instant,
        now: Instant,
    ) -> Result<()> {
        let Self {
            socket,
            auth,
            routes,
        } = self;
        routes.accept(addresses, now);
        routes.expire(dp, auth, assigned, now);
        for _ in 0..64 {
            let (size, source, local) = match net::receive(socket, packet) {
                Ok(v) => v,
                Err(e) if net::receive_error(&e) => break,
                Err(e) => return Err(e.into()),
            };
            if size > crate::protocol::MAX_PAYLOAD
                || Instant::now() >= gate_until
                || !local.present(assigned)
            {
                continue;
            }
            let tuple = RelayTuple {
                peer: source,
                local: SocketAddr::new(local.ip, routes.config.listen.port()),
                interface: local.interface,
            };
            let Some(request) = auth.authenticate(&packet[..size]) else {
                if let Some(bound) = routes.bindings.get(&tuple) {
                    if Instant::now() < bound.expires.min(gate_until) {
                        let _ = bound.socket.send_to(&packet[..size], bound.destination);
                    }
                }
                continue;
            };
            let response = auth.handle_at(request, tuple, now, |client| {
                routes
                    .install(client, assigned, now, |a, b, expires| {
                        dp.install(a, b, expires)
                    })
                    .inspect_err(|e| eprintln!("binding rejected: {e:#}"))
                    .ok()
            });
            if let Some(response) = response {
                let _ = net::send(socket, &response, source, local);
            }
        }

        Ok(())
    }
}
fn listener_addresses(listeners: &[Listener], assigned: &[net::Local]) -> Vec<SocketAddr> {
    let mut result = vec![];
    for listener in listeners {
        let listen = listener.routes.config.listen;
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
pub fn run(config: Config) -> Result<()> {
    ensure!(
        !config.quota_command.is_empty(),
        "quota_command is required; failure closes the relay"
    );
    ensure!(
        !config.endpoints.is_empty() && config.endpoints.len() <= 8,
        "configure 1..8 endpoints"
    );
    let key = crate::read_key(&config.key_file)?;
    let names: Vec<_> = config
        .endpoints
        .iter()
        .map(|e| e.upstream.clone())
        .collect();
    let mut resolver = Resolver::new(&names);
    let mut listeners = config
        .endpoints
        .into_iter()
        .map(|endpoint| Listener::open(endpoint, &key))
        .collect::<Result<Vec<_>>>()?;
    let mut assigned = net::addresses(&config.interfaces)?;
    let mut addresses = listener_addresses(&listeners, &assigned);
    let mut dp = Dataplane::load(&config.interfaces, &addresses)
        .context("load XDP program and check map ABI")?;
    let mut next_gate = Instant::now();
    let mut next_addresses = Instant::now();
    let mut next_stats = Instant::now();
    let mut packet = [0; 65535];
    let mut gate_until = Instant::now();
    while !crate::stopping() {
        let now = Instant::now();
        if now >= next_gate {
            let allowed = Command::new("timeout")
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
        for (listener, answers) in listeners.iter_mut().zip(&resolver.addresses) {
            listener.poll(&mut dp, &assigned, answers, &mut packet, gate_until, now)?;
        }
        if now >= next_stats {
            let c = dp.counts()?;
            let allowed = Instant::now() < gate_until;
            net::health(serde_json::json!({"role":"relay", "quota_gate":allowed,
                "active_lanes":listeners.iter().map(|l|l.routes.bindings.len()).sum::<usize>(),
                "packets":c.packets,"denied":c.denied,"forwarding_errors":c.route_errors}));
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
            routes: Routes::new(Endpoint {
                listen: "0.0.0.0:443".parse().unwrap(),
                source: None,
                upstream: "landing.example.net:443".into(),
            }),
        }
    }
    #[test]
    fn successful_family_withdrawal_starts_absolute_drain() {
        for (listen, own, other, source) in [
            ("0.0.0.0:443", "127.0.0.2:443", "[::1]:443", "127.0.0.1:0"),
            ("[::]:443", "[::1]:443", "127.0.0.2:443", "[::1]:0"),
        ] {
            let mut listener = listener().routes;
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
            let assigned = [net::Local {
                ip: local.ip(),
                interface: 1,
            }];
            listener.config.source = Some(local.ip());
            let bind = |routes: &mut Routes, tuple, sec| {
                routes.install(
                    tuple,
                    &assigned,
                    now + Duration::from_secs(sec),
                    |_, _, _| Ok(()),
                )
            };
            assert_eq!(
                bind(&mut listener, client, 0).unwrap(),
                Destination(1, None)
            );
            let nat = listener.bindings[&client].socket.local_addr().unwrap();
            listener.accept(&[other], now + Duration::from_secs(1));
            assert!(bind(&mut listener, fresh, 2).is_err());
            let deadline = listener.bindings[&client].drain.unwrap();
            assert_eq!(deadline, now + Duration::from_secs(61));
            for second in [2, 30, 59, 60] {
                listener.accept(&[other], now + Duration::from_secs(second));
                assert_eq!(
                    bind(&mut listener, client, second).unwrap(),
                    Destination(2, Some((61 - second) as u16 * 1000))
                );
                assert_eq!(listener.bindings[&client].socket.local_addr().unwrap(), nat);
                assert_eq!(listener.bindings[&client].expires, deadline);
                assert_eq!(listener.bindings[&client].destination, own);
            }
            assert!(bind(&mut listener, client, 61).is_err());
            listener.accept(&[own, other], now + Duration::from_secs(62));
            assert_eq!(
                bind(&mut listener, fresh, 62).unwrap(),
                Destination(3, None)
            );
            assert!(
                bind(&mut listener, client, 62).is_err(),
                "old tuple silently migrated"
            );
        }
    }

    #[test]
    fn dns_order_keeps_destination() {
        let mut listener = listener().routes;
        let now = Instant::now();
        let a = "127.0.0.2:443".parse().unwrap();
        let b = "127.0.0.3:443".parse().unwrap();
        listener.accept(&[a, b], now);
        listener.accept(&[b, a], now);
        assert_eq!(listener.destination, Some(a));
        listener.accept(&[b], now);
        assert_eq!(listener.epoch, 2);
        listener.accept(&[b], now + Duration::from_secs(59));
        assert_eq!(listener.destination, Some(b));
        assert_eq!(listener.epoch, 2);
    }
    #[test]
    fn listener_and_landing_ports_are_independent() {
        let mut alt = listener();
        alt.routes.config.listen = "192.0.2.1:5443".parse().unwrap();
        let landing = "192.0.2.2:9443".parse().unwrap();
        alt.routes.accept(&[landing], Instant::now());
        assert_eq!(alt.routes.destination, Some(landing));
        let local = net::Local {
            ip: alt.routes.config.listen.ip(),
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
