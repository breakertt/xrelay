//! Socket-level checks for the private namespace acceptance test.
#![allow(dead_code)]
#[path = "../src/net.rs"]
mod net;
#[path = "../src/protocol.rs"]
mod protocol;
#[path = "../src/relay_protocol.rs"]
mod relay_protocol;
use anyhow::{ensure, Result};
use std::{
    net::{SocketAddr, UdpSocket},
    time::{Duration, Instant},
};
fn receive(socket: &UdpSocket, expected: SocketAddr) -> Result<Vec<u8>> {
    let mut buffer = [0; 2048];
    let (n, peer) = socket.recv_from(&mut buffer)?;
    ensure!(peer == expected, "reply source {peer}, expected {expected}");
    Ok(buffer[..n].to_vec())
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let targets: Vec<SocketAddr> = args[3..].iter().map(|s| s.parse().unwrap()).collect();
    let key: [u8; 32] = std::fs::read(&args[2])?.try_into().unwrap();
    let bind = if targets[0].is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind)?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    if args[1] == "pktinfo" {
        let listener = net::socket(bind.parse()?)?;
        for mut destination in targets {
            destination.set_port(listener.local_addr()?.port());
            socket.send_to(b"pktinfo payload", destination)?;
            let mut buffer = [0; 64];
            let (n, peer, local) = net::receive(&listener, &mut buffer)?;
            ensure!(local.ip == destination.ip(), "wrong pktinfo address");
            net::send(&listener, &buffer[..n], peer, local)?;
            ensure!(
                receive(&socket, destination)? == b"pktinfo payload",
                "payload changed"
            );
        }
    } else if args[1] == "relay" {
        for destination in targets {
            let mut client = relay_protocol::RelayClient::new(&key, Instant::now());
            let start = Instant::now();
            while !client.authorized(Instant::now()) {
                ensure!(
                    start.elapsed() < Duration::from_secs(6),
                    "relay auth timeout"
                );
                if let Some(packet) = client.poll(Instant::now()) {
                    socket.send_to(&packet, destination)?;
                }
                client.receive(&receive(&socket, destination)?, Instant::now());
            }
            socket.send_to(b"relay payload", destination)?;
            ensure!(
                receive(&socket, destination)? == b"relay payload",
                "payload changed"
            );
        }
    } else if args[1] == "landing" {
        use protocol::{Codec, Control, GroupRoute, Kind, RouteLane, CONTROL_BUDGET};
        let codec = Codec::new(&key);
        let session = rand::random();
        for (index, destination) in targets.into_iter().enumerate() {
            let mut m = Control::new(Kind::Hello, session, index as u64 + 1, 1);
            for (kind, expected, size) in [
                (Kind::Hello, Kind::Challenge, CONTROL_BUDGET),
                (Kind::Confirm, Kind::Ready, CONTROL_BUDGET),
                (Kind::Probe, Kind::Pong, 1400),
                (Kind::Select, Kind::Selected, CONTROL_BUDGET),
            ] {
                m.kind = kind;
                m.budget = 1400;
                m.generation = index as u64 + 1;
                if m.kind == Kind::Select {
                    m.schedule = vec![GroupRoute(0, RouteLane(m.lane, m.verified), None)];
                }
                socket.send_to(&codec.seal(&m, false, size)?, destination)?;
                let packet = receive(&socket, destination)?;
                ensure!(packet.len() == size, "wrong landing response size");
                let reply = codec.open(&packet, true).unwrap();
                ensure!(reply.kind == expected, "unexpected landing response");
                if reply.kind == Kind::Pong {
                    m.pong = reply.seq;
                    m.verified = packet.len() as u16;
                }
                m.token = reply.token;
                m.seq += 1;
            }
            socket.send_to(b"landing payload", destination)?;
            ensure!(
                receive(&socket, destination)? == b"landing payload",
                "payload changed"
            );
        }
    } else {
        anyhow::bail!("unknown probe mode");
    }
    println!(
        "PASS {} two local addresses, one peer tuple, exact reply source",
        args[1]
    );
    Ok(())
}
