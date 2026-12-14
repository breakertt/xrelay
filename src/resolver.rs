//! Each entry has one serial worker. Its results arrive in lookup order.
use std::{
    io,
    net::{SocketAddr, ToSocketAddrs},
    sync::mpsc::{self, Receiver},
    time::Duration,
};

/// Keep deterministic IPv4/IPv6 coverage before either the DNS or lane limit.
pub fn bounded_addresses(mut sorted: Vec<SocketAddr>) -> Vec<SocketAddr> {
    sorted.sort_unstable();
    sorted.dedup();
    let (ipv4, ipv6) = sorted.split_at(sorted.partition_point(SocketAddr::is_ipv4));
    (0..sorted.len())
        .flat_map(|i| [ipv4.get(i), ipv6.get(i)])
        .flatten()
        .copied()
        .take(32)
        .collect()
}

pub struct Resolver {
    pub addresses: Vec<Vec<SocketAddr>>,
    receiver: Receiver<(usize, Vec<SocketAddr>)>,
}
impl Resolver {
    pub fn new(names: &[String]) -> Self {
        Self::with_lookup(names, |name| name.to_socket_addrs().map(|a| a.collect()))
    }
    fn with_lookup(
        names: &[String],
        lookup: impl Fn(&str) -> io::Result<Vec<SocketAddr>> + Send + Sync + 'static,
    ) -> Self {
        let (sender, receiver) = mpsc::sync_channel(names.len().max(1));
        let lookup = std::sync::Arc::new(lookup);
        let mut addresses = vec![vec![]; names.len()];
        for (entry, name) in names.iter().enumerate() {
            if let Ok(addr) = name.parse() {
                addresses[entry].push(addr);
                continue;
            }
            let (sender, name, lookup) = (sender.clone(), name.clone(), lookup.clone());
            // One worker per configured entry (at most 24), never one per refresh.
            std::thread::spawn(move || loop {
                let answer = match lookup(&name) {
                    Ok(a) if !a.is_empty() => bounded_addresses(a),
                    result => {
                        let error = result
                            .err()
                            .unwrap_or_else(|| io::Error::other("empty answer"));
                        eprintln!("DNS {name}: {error}; retain last good answer");
                        vec![]
                    }
                };
                if sender.send((entry, answer)).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_secs(30));
            });
        }
        Self {
            addresses,
            receiver,
        }
    }
    pub fn poll(&mut self) -> bool {
        let mut changed = false;
        for (entry, answer) in self.receiver.try_iter() {
            if !answer.is_empty() && self.addresses[entry] != answer {
                self.addresses[entry] = answer;
                changed = true;
            }
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn large_answer_keeps_both_families_before_limit() {
        let mut addresses: Vec<SocketAddr> = (1..=40)
            .map(|n| format!("192.0.2.{n}:443").parse().unwrap())
            .collect();
        let ipv6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        addresses.push(ipv6);
        let answers = bounded_addresses(addresses);
        assert_eq!(answers.len(), 32);
        assert!(
            answers.contains(&ipv6),
            "IPv4 sort order removed all IPv6 answers"
        );
    }

    #[test]
    fn stalled_lookup_does_not_block_forwarding_or_other_entry() {
        let gate = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let worker_gate = gate.clone();
        let mut resolver = Resolver::with_lookup(
            &[
                "stalled.example.net:443".into(),
                "working.example.net:443".into(),
            ],
            move |name| {
                if name.starts_with("stalled") {
                    let (lock, wake) = &*worker_gate;
                    let _guard = wake
                        .wait_while(lock.lock().unwrap(), |released| !*released)
                        .unwrap();
                }
                Ok(vec!["127.0.0.1:443".parse().unwrap()])
            },
        );
        let inbound = crate::net::socket("127.0.0.1:0".parse().unwrap()).unwrap();
        let app = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        app.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        for _ in 0..100 {
            resolver.poll();
            app.send_to(b"unchanged payload", inbound.local_addr().unwrap())
                .unwrap();
            let mut buffer = [0; 64];
            let (n, peer, local) = crate::net::receive(&inbound, &mut buffer).unwrap();
            crate::net::send(&inbound, &buffer[..n], peer, local).unwrap();
            let n = app.recv(&mut buffer).unwrap();
            assert_eq!(&buffer[..n], b"unchanged payload");
            if !resolver.addresses[1].is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(!resolver.addresses[1].is_empty());
        assert!(resolver.addresses[0].is_empty());
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
    }

    #[test]
    fn dual_stack_order_and_empty_answers_preserve_identity() {
        let (sender, receiver) = mpsc::channel();
        let mut resolver = Resolver {
            addresses: vec![vec![]],
            receiver,
        };
        let v4: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        sender
            .send((0, bounded_addresses(vec![v6, v4, v4])))
            .unwrap();
        assert!(resolver.poll());
        assert_eq!(resolver.addresses[0], vec![v4, v6]);
        sender.send((0, vec![v4, v6])).unwrap();
        sender.send((0, vec![])).unwrap();
        assert!(!resolver.poll());
        assert_eq!(resolver.addresses[0], vec![v4, v6]);
        sender.send((0, vec![v4])).unwrap();
        sender.send((0, vec![v6])).unwrap();
        assert!(resolver.poll());
        assert_eq!(resolver.addresses[0], vec![v6]);
    }
}
