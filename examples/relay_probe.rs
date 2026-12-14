//! Isolated namespace test driver. This is not a network service.
#![allow(dead_code)]
#[path = "../src/relay_protocol.rs"]
mod relay_protocol;
#[path = "../src/wire.rs"]
mod wire;
use anyhow::{ensure, Result};
use relay_protocol::RelayClient;
use std::{
    net::{SocketAddr, UdpSocket},
    path::Path,
    time::{Duration, Instant},
};
fn auth(socket: &UdpSocket, key: &[u8; 32], seconds: u64) -> Result<Vec<u8>> {
    let mut client = RelayClient::new(key, Instant::now());
    let start = Instant::now();
    let mut last = vec![];
    let mut buf = [0; 2048];
    while start.elapsed() < Duration::from_secs(seconds) {
        if let Some(packet) = client.poll(Instant::now()) {
            socket.send(&packet)?;
            last = packet;
        }
        if let Ok(n) = socket.recv(&mut buf) {
            client.receive(&buf[..n], Instant::now());
        }
        if client.authorized(Instant::now()) {
            return Ok(last);
        }
    }
    anyhow::bail!("authentication timed out")
}
fn echo(socket: &UdpSocket, payload: &[u8], expected: bool) -> Result<()> {
    let mut buf = [0; 2048];
    while socket.recv(&mut buf).is_ok() {}
    socket.send(payload)?;
    match socket.recv(&mut buf) {
        Ok(n) => ensure!(
            expected && &buf[..n] == payload,
            "unexpected echo or payload corruption"
        ),
        Err(e) => ensure!(!expected, "missing echo length={}: {e}", payload.len()),
    }
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let target: SocketAddr = args[1].parse()?;
    let key: [u8; 32] = std::fs::read(&args[2])?.try_into().unwrap();
    let socket = UdpSocket::bind(&args[3])?;
    socket.connect(target)?;
    socket.set_read_timeout(Some(Duration::from_millis(150)))?;
    echo(&socket, b"unauthorized", false)?;
    ensure!(auth(&socket, &[99; 32], 2).is_err(), "wrong key accepted");
    let replay = auth(&socket, &key, 5)?;
    for length in [1, 100, 1200, 1400] {
        echo(&socket, &vec![0x61; length], true)?;
    }
    let marker = b"\0XRLY\x01\0\0application collision";
    echo(&socket, marker, true)?;
    println!(
        "PASS admission, wrong key, payload integrity, marker collision {}",
        target
    );
    if args.len() > 4 {
        let gate = Path::new(&args[4]);
        std::fs::write(gate, "deny\n")?;
        std::thread::sleep(Duration::from_secs(4));
        echo(&socket, b"quota-denied", false)?;
        std::fs::write(gate, "allow\n")?;
        std::thread::sleep(Duration::from_secs(3));
        echo(&socket, b"quota-restored", true)?;
        let pid: i32 = std::fs::read_to_string(&args[5])?.trim().parse()?;
        unsafe {
            libc::kill(pid, libc::SIGSTOP);
        }
        std::thread::sleep(Duration::from_secs(4));
        let stopped = echo(&socket, b"daemon-stopped", false);
        unsafe {
            libc::kill(pid, libc::SIGCONT);
        }
        stopped?;
        std::thread::sleep(Duration::from_secs(3));
        echo(&socket, b"daemon-resumed", true)?;
        println!("PASS quota and daemon heartbeat expiry {}", target);
        std::thread::sleep(Duration::from_secs(31));
        auth(&socket, &key, 5)?;
        echo(&socket, b"renewed", true)?;
        socket.send(&replay)?;
        std::thread::sleep(Duration::from_millis(200));
        println!("PASS fresh renewal {}", target);
        std::thread::sleep(Duration::from_secs(61));
        echo(&socket, b"expired", false)?;
        socket.send(&replay)?;
        std::thread::sleep(Duration::from_millis(200));
        echo(&socket, b"replay-cannot-renew", false)?;
        auth(&socket, &key, 5)?;
        echo(&socket, b"fresh-after-expiry", true)?;
        println!("PASS binding expiry and captured-confirm replay {}", target);
    }
    Ok(())
}
