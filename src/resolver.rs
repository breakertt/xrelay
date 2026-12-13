//! Bounded DNS workers publish versioned answers. Forwarding never performs a lookup.
use std::{
    io,
    net::{SocketAddr, ToSocketAddrs},
    sync::mpsc::{self, Receiver},
    time::Duration,
};

/// Keep deterministic IPv4/IPv6 coverage before either the DNS or lane limit.
pub fn bounded_addresses(addresses: &[SocketAddr], limit: usize) -> Vec<SocketAddr> {
    let mut sorted = addresses.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut ipv4 = sorted.iter().copied().filter(SocketAddr::is_ipv4);
    let mut ipv6 = sorted.iter().copied().filter(SocketAddr::is_ipv6);
    let mut result = Vec::new();
    while result.len() < limit {
        let pair = [ipv4.next(), ipv6.next()];
        if pair == [None, None] {
            break;
        }
        for address in pair.into_iter().flatten() {
            if result.len() < limit {
                result.push(address);
            }
        }
    }
    result
}

pub struct Answers {
    pub addresses: Vec<Vec<SocketAddr>>,
    accepted: Vec<u64>,
}
impl Answers {
    pub fn new(names: &[String]) -> Self {
        Self {
            addresses: names
                .iter()
                .map(|n| n.parse().into_iter().collect())
                .collect(),
            accepted: vec![0; names.len()],
        }
    }
    pub fn accept(
        &mut self,
        entry: usize,
        identity: u64,
        answer: io::Result<Vec<SocketAddr>>,
    ) -> bool {
        if identity <= self.accepted[entry] {
            return false;
        }
        self.accepted[entry] = identity;
        let Ok(addresses) = answer else {
            return false;
        };
        let addresses = bounded_addresses(&addresses, 32);
        if addresses.is_empty() || addresses == self.addresses[entry] {
            return false;
        }
        self.addresses[entry] = addresses;
        true
    }
}

type Answer = (usize, u64, io::Result<Vec<SocketAddr>>);
pub struct Resolver {
    pub answers: Answers,
    receiver: Receiver<Answer>,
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
        for (entry, name) in names.iter().enumerate() {
            if name.parse::<SocketAddr>().is_ok() {
                continue;
            }
            let (sender, name, lookup) = (sender.clone(), name.clone(), lookup.clone());
            // One worker per configured entry (at most 24), never one per refresh.
            std::thread::spawn(move || {
                for identity in 1..u64::MAX {
                    let answer = lookup(&name).and_then(|a| {
                        if a.is_empty() {
                            Err(io::Error::other("empty DNS answer"))
                        } else {
                            Ok(a)
                        }
                    });
                    if let Err(error) = &answer {
                        eprintln!("DNS {name}: {error}; retain last good answer");
                    }
                    if sender.send((entry, identity, answer)).is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_secs(30));
                }
            });
        }
        Self {
            answers: Answers::new(names),
            receiver,
        }
    }
    pub fn poll(&mut self) -> bool {
        let mut changed = false;
        while let Ok((entry, identity, result)) = self.receiver.try_recv() {
            changed |= self.answers.accept(entry, identity, result);
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn large_answer_keeps_both_families_before_limit() {
        let mut answers = Answers::new(&["relay.example.net:443".into()]);
        let mut addresses: Vec<SocketAddr> = (1..=40)
            .map(|n| format!("192.0.2.{n}:443").parse().unwrap())
            .collect();
        let ipv6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        addresses.push(ipv6);
        answers.accept(0, 1, Ok(addresses));
        assert_eq!(answers.addresses[0].len(), 32);
        assert!(
            answers.addresses[0].contains(&ipv6),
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
            if !resolver.answers.addresses[1].is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(!resolver.answers.addresses[1].is_empty());
        assert!(resolver.answers.addresses[0].is_empty());
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
    }

    #[test]
    fn dual_stack_order_failure_and_late_answers_preserve_identity() {
        let mut answers = Answers::new(&["relay.example.net:443".into()]);
        let v4: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        assert!(answers.accept(0, 2, Ok(vec![v6, v4, v4])));
        assert_eq!(answers.addresses[0], vec![v4, v6]);
        assert!(!answers.accept(0, 3, Ok(vec![v4, v6])));
        assert!(!answers.accept(0, 4, Err(io::Error::other("lookup failed"))));
        assert!(!answers.accept(0, 2, Ok(vec![v6])));
        assert_eq!(answers.addresses[0], vec![v4, v6]);
        assert!(answers.accept(0, 5, Ok(vec![v6])));
        assert_eq!(answers.addresses[0], vec![v6]);
    }
}
