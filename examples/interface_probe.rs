//! One persistent peer socket for the private interface-ownership test.
#![allow(dead_code)]
#[path = "../src/relay_protocol.rs"]
mod relay_protocol;
#[path = "../src/wire.rs"]
mod wire;
use anyhow::{ensure, Result};
use std::{
    net::{SocketAddr, UdpSocket},
    path::PathBuf,
    time::{Duration, Instant},
};
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let remote: SocketAddr = args[1].parse()?;
    let key: [u8; 32] = std::fs::read(&args[2])?.try_into().unwrap();
    let socket = UdpSocket::bind(&args[3])?;
    socket.connect(remote)?;
    socket.set_read_timeout(Some(Duration::from_millis(50)))?;
    let command = PathBuf::from(&args[4]);
    let mut previous = String::new();
    loop {
        let value = std::fs::read_to_string(&command).unwrap_or_default();
        if value.is_empty() || value == previous {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }
        previous = value.clone();
        let (seq, action) = value.split_once(' ').unwrap();
        let mut buffer = [0; 2048];
        if action == "auth" {
            let start = Instant::now();
            let mut client = relay_protocol::RelayClient::new(&key, start);
            while !client.authorized(Instant::now()) {
                ensure!(
                    start.elapsed() < Duration::from_secs(6),
                    "authentication timed out"
                );
                if let Some(packet) = client.poll(Instant::now()) {
                    socket.send(&packet)?;
                }
                if let Ok(n) = socket.recv(&mut buffer) {
                    client.receive(&buffer[..n], Instant::now());
                }
            }
            println!(
                "{}",
                serde_json::json!({"seq":seq,"action":action,"ok":true})
            );
        } else {
            for _ in 0..64 {
                if socket.recv(&mut buffer).is_err() {
                    break;
                }
            }
            let payload = format!("interface:{}:{seq}", args[5]);
            socket.send(payload.as_bytes())?;
            let start = Instant::now();
            let mut received = false;
            while start.elapsed() < Duration::from_millis(300) {
                if let Ok(n) = socket.recv(&mut buffer) {
                    if buffer[..n] == *payload.as_bytes() {
                        received = true;
                        break;
                    }
                }
            }
            println!(
                "{}",
                serde_json::json!({"seq":seq,"action":action,"payload":payload,"ok":received})
            );
        }
    }
}
