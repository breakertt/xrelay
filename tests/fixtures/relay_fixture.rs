//! Private authenticated userspace fixture for unprivileged process tests.
//! Production always uses the XDP relay role.
#![allow(dead_code)]
#[path = "../../src/relay_protocol.rs"]
mod relay_protocol;
#[path = "../../src/wire.rs"]
mod wire;
use anyhow::Result;
use relay_protocol::{Destination, RelayServer, RelayTuple};
use std::{
    collections::HashMap,
    net::{SocketAddr, UdpSocket},
    time::{Duration, Instant},
};
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let remote: SocketAddr = args[1].parse()?;
    let key: [u8; 32] = std::fs::read(&args[2])?.try_into().unwrap();
    let local = if remote.is_ipv4() {
        "127.0.0.1:0"
    } else {
        "[::1]:0"
    };
    let front = UdpSocket::bind(local)?;
    front.set_nonblocking(true)?;
    println!("{}", front.local_addr()?);
    let mut auth = RelayServer::new(&key);
    let mut bindings: HashMap<RelayTuple, (UdpSocket, Instant)> = HashMap::new();
    let mut bytes = [0; 65535];
    loop {
        let now = Instant::now();
        bindings.retain(|_, (_, until)| *until > now);
        for _ in 0..64 {
            let Ok((size, peer)) = front.recv_from(&mut bytes) else {
                break;
            };
            let tuple = RelayTuple {
                peer,
                local: front.local_addr()?,
                interface: 1,
            };
            if let Some(request) = auth.authenticate(&bytes[..size]) {
                if let Some(response) = auth.handle_at(request, tuple, now, |tuple| {
                    if let std::collections::hash_map::Entry::Vacant(entry) = bindings.entry(tuple)
                    {
                        let socket = UdpSocket::bind(local).ok()?;
                        socket.connect(remote).ok()?;
                        socket.set_nonblocking(true).ok()?;
                        entry.insert((socket, now + Duration::from_secs(60)));
                    }
                    bindings.get_mut(&tuple)?.1 = now + Duration::from_secs(60);
                    Some(Destination(1, None))
                }) {
                    front.send_to(&response, peer)?;
                }
            } else if let Some((socket, _)) = bindings.get(&tuple) {
                let _ = socket.send(&bytes[..size]);
            }
        }
        for (tuple, (socket, _)) in &bindings {
            for _ in 0..64 {
                let Ok(size) = socket.recv(&mut bytes) else {
                    break;
                };
                let _ = front.send_to(&bytes[..size], tuple.peer);
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
