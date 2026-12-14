//! Linux UDP sockets preserve datagram boundaries and never fragment outer packets.
use anyhow::Result;
use nix::sys::socket::{
    self as sys, sockopt, AddressFamily, ControlMessage, ControlMessageOwned, MsgFlags, SockFlag,
    SockType, SockaddrStorage,
};
use nix::sys::time::TimeSpec;
use std::{
    io::{self, IoSlice, IoSliceMut},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    os::fd::AsRawFd,
};

pub fn socket(addr: SocketAddr) -> Result<UdpSocket> {
    let (family, level, option, mode) = match addr {
        SocketAddr::V4(_) => (
            AddressFamily::Inet,
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_DO,
        ),
        SocketAddr::V6(_) => (
            AddressFamily::Inet6,
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            libc::IPV6_PMTUDISC_DO,
        ),
    };
    let flags = SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK;
    let fd = sys::socket(family, SockType::Datagram, flags, None)?;
    sys::setsockopt(&fd, sockopt::ReceiveTimestampns, &true)?;
    if addr.is_ipv6() {
        sys::setsockopt(&fd, sockopt::Ipv6V6Only, &true)?;
        sys::setsockopt(&fd, sockopt::Ipv6RecvPacketInfo, &true)?;
    } else {
        sys::setsockopt(&fd, sockopt::Ipv4PacketInfo, &true)?;
    }
    // nix does not expose the Linux MTU discovery mode. Both options read one int.
    let value = std::ptr::from_ref(&mode).cast();
    if unsafe { libc::setsockopt(fd.as_raw_fd(), level, option, value, size_of::<i32>() as _) } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    sys::bind(fd.as_raw_fd(), &SockaddrStorage::from(addr))?;
    Ok(fd.into())
}
pub fn connected(remote: SocketAddr) -> Result<UdpSocket> {
    let ip = if remote.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    let s = socket(SocketAddr::new(ip, 0))?;
    s.connect(remote)?;
    Ok(s)
}
/// A received destination is part of authorization and controls the reply source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Local {
    pub ip: IpAddr,
    pub interface: u32,
}

impl Local {
    // Linux can receive an address through a different interface from its owner.
    pub fn present(self, assigned: &[Self]) -> bool {
        assigned.iter().any(|address| address.ip == self.ip)
    }
}

fn ip_address(addr: &SockaddrStorage) -> Option<SocketAddr> {
    addr.as_sockaddr_in()
        .copied()
        .map(Into::into)
        .or_else(|| addr.as_sockaddr_in6().copied().map(Into::into))
}

fn datagram(
    socket: &UdpSocket,
    bytes: &mut [u8],
) -> io::Result<(usize, SocketAddr, Local, TimeSpec)> {
    #[repr(align(8))]
    struct Control(
        [u8; sys::cmsg_space::<libc::in6_pktinfo>() + sys::cmsg_space::<libc::timespec>()],
    );
    let mut control = Control([0; _]);
    let mut iov = [IoSliceMut::new(bytes)];
    let msg = sys::recvmsg::<SockaddrStorage>(
        socket.as_raw_fd(),
        &mut iov,
        Some(&mut control.0),
        MsgFlags::empty(),
    )?;
    if msg
        .flags
        .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC)
    {
        return Err(io::Error::other("truncated UDP message"));
    }
    let peer = msg
        .address
        .as_ref()
        .and_then(ip_address)
        .ok_or_else(|| io::Error::other("non-IP peer"))?;
    let mut local = None;
    let mut arrival = None;
    for c in msg.cmsgs()? {
        match c {
            ControlMessageOwned::ScmTimestampns(t) => arrival = Some(t),
            ControlMessageOwned::Ipv4PacketInfo(info) => {
                local = Some(Local {
                    ip: Ipv4Addr::from(info.ipi_addr.s_addr.to_ne_bytes()).into(),
                    interface: info.ipi_ifindex as u32,
                })
            }
            ControlMessageOwned::Ipv6PacketInfo(info) => {
                local = Some(Local {
                    ip: Ipv6Addr::from(info.ipi6_addr.s6_addr).into(),
                    interface: info.ipi6_ifindex,
                })
            }
            _ => {}
        }
    }
    let local = local.ok_or_else(|| io::Error::other("missing UDP pktinfo"))?;
    let arrival = arrival.ok_or_else(|| io::Error::other("missing UDP timestamp"))?;
    Ok((msg.bytes, peer, local, arrival))
}

pub fn receive(socket: &UdpSocket, bytes: &mut [u8]) -> io::Result<(usize, SocketAddr, Local)> {
    let (len, peer, local, _) = datagram(socket, bytes)?;
    Ok((len, peer, local))
}

pub struct Packet {
    arrival: TimeSpec,
    pub index: usize,
    pub peer: SocketAddr,
    pub local: Local,
    pub data: Box<[u8]>,
}

impl Packet {
    pub fn arrival_us(&self) -> i64 {
        use nix::sys::time::TimeValLike;
        self.arrival.num_microseconds()
    }
}

/// Merge queued packets by kernel arrival time. Draining each socket straight
/// into QUIC would deliver a burst of even packets before the odd ones.
pub fn incoming<'a>(
    sockets: impl Iterator<Item = &'a UdpSocket>,
    stats: &mut Counters,
) -> Result<Vec<Packet>> {
    let cutoff = nix::time::ClockId::CLOCK_REALTIME.now()?;
    let mut packets = Vec::new();
    let mut buffer = [0; 65535];
    for (index, socket) in sockets.enumerate() {
        let mut previous = None;
        for _ in 0..64 {
            let Some((n, peer, local, at)) = stats.received(datagram(socket, &mut buffer)) else {
                break;
            };
            if n > crate::protocol::MAX_PAYLOAD {
                stats.oversize += 1;
                continue;
            }
            // Preserve socket FIFO even across a backwards wall-clock step.
            let arrival = previous.map_or(at, |t| at.max(t));
            previous = Some(arrival);
            packets.push(Packet {
                arrival,
                index,
                peer,
                local,
                data: buffer[..n].into(),
            });
            // A burst that started during this scan may still be queued on
            // an earlier socket. Do not let the whole burst overtake it.
            if at > cutoff {
                break;
            }
        }
    }
    packets.sort_by_key(|p| p.arrival);
    Ok(packets)
}

pub fn send(socket: &UdpSocket, bytes: &[u8], peer: SocketAddr, local: Local) -> io::Result<usize> {
    let addr = SockaddrStorage::from(peer);
    let send = |info| {
        sys::sendmsg(
            socket.as_raw_fd(),
            &[IoSlice::new(bytes)],
            &[info],
            MsgFlags::empty(),
            Some(&addr),
        )
    };
    Ok(match local.ip {
        IpAddr::V4(ip) => send(ControlMessage::Ipv4PacketInfo(&libc::in_pktinfo {
            ipi_ifindex: local.interface as _,
            ipi_spec_dst: libc::in_addr {
                s_addr: u32::from_ne_bytes(ip.octets()),
            },
            ipi_addr: libc::in_addr { s_addr: 0 },
        }))?,
        IpAddr::V6(ip) => send(ControlMessage::Ipv6PacketInfo(&libc::in6_pktinfo {
            ipi6_ifindex: local.interface,
            ipi6_addr: libc::in6_addr {
                s6_addr: ip.octets(),
            },
        }))?,
    })
}

/// Read assigned interface addresses. Never infer authorization from a DNS answer.
pub fn addresses(interfaces: &[String]) -> io::Result<Vec<Local>> {
    let mut result = vec![];
    for item in nix::ifaddrs::getifaddrs()? {
        if !interfaces.is_empty() && !interfaces.contains(&item.interface_name) {
            continue;
        }
        if let Some(addr) = item.address.as_ref().and_then(ip_address) {
            result.push(Local {
                ip: addr.ip(),
                interface: nix::net::if_::if_nametoindex(item.interface_name.as_str()).unwrap_or(0),
            });
        }
    }
    Ok(result)
}

pub fn receive_error(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::WouldBlock
}

#[derive(Default, serde::Serialize)]
pub struct Counters {
    pub data_in: u64,
    pub duplicates: u64,
    pub data_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub unbound: u64,
    pub oversize: u64,
    pub control_in: u64,
    pub control_out: u64,
    pub receipt_bytes: u64,
    pub repairs: u64,
    pub repair_bytes: u64,
    pub confirmed: u64,
    pub early_copies: u64,
    pub handoff_copies: u64,
    pub order_timeouts: u64,
    pub pong_selections: u64,
    pub timing_samples: u64,
    pub errors: u64,
    pub queue_drops: u64,
}
impl Counters {
    /// End the batch on any error. Only an empty socket is routine.
    pub fn received<T>(&mut self, result: io::Result<T>) -> Option<T> {
        result
            .map_err(|e| self.errors += u64::from(!receive_error(&e)))
            .ok()
    }

    pub fn control(&mut self, result: io::Result<usize>) -> io::Result<usize> {
        if result.is_ok() {
            self.control_out += 1;
        } else {
            self.errors += 1;
        }
        result
    }

    pub fn sent(&mut self, success: bool, length: usize) {
        if success {
            self.data_out += 1;
            self.bytes_out += length as u64;
        } else {
            self.errors += 1;
        }
    }
}
pub fn log(value: serde_json::Value) {
    println!("{value}");
}

/// Service health contains counters and routing decisions, never keys or control tokens.
pub fn health(value: serde_json::Value) {
    let Some(path) = std::env::var_os("XRELAY_HEALTH_FILE") else {
        return;
    };
    let path = std::path::PathBuf::from(path);
    let temporary = path.with_extension("pending");
    let result = (|| -> anyhow::Result<()> {
        let mut value = value;
        value["updated_unix"] = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs()
            .into();
        std::fs::write(&temporary, serde_json::to_vec(&value)?)?;
        std::fs::rename(&temporary, &path)?;
        Ok(())
    })();
    if let Err(error) = result {
        eprintln!("write service health: {error:#}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_sockets_deliver_interleaved_bursts_in_arrival_order() {
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sockets = [
            socket("0.0.0.0:0".parse().unwrap()).unwrap(),
            connected(sender.local_addr().unwrap()).unwrap(),
        ];
        let mut stats = Counters::default();
        let order = [1, 0, 0, 1, 0, 1, 1, 1, 0];
        for (seq, index) in order.into_iter().enumerate() {
            let port = sockets[index].local_addr().unwrap().port();
            sender
                .send_to(&[seq as u8], (Ipv4Addr::LOCALHOST, port))
                .unwrap();
        }
        let packets = incoming(sockets.iter(), &mut stats).unwrap();
        assert_eq!(packets.len(), order.len());
        for (seq, p) in packets.iter().enumerate() {
            assert_eq!(p.index, order[seq]);
            assert_eq!(&*p.data, &[seq as u8]);
            assert_eq!(p.peer, sender.local_addr().unwrap());
            assert_eq!(p.local.ip, Ipv4Addr::LOCALHOST);
        }
        assert_eq!(stats.errors, 0);
    }

    #[test]
    fn wildcard_reply_uses_each_destination_address() {
        let listener = socket("0.0.0.0:0".parse().unwrap()).unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        for ip in ["127.0.0.1", "127.0.0.2"] {
            let destination =
                SocketAddr::new(ip.parse().unwrap(), listener.local_addr().unwrap().port());
            peer.send_to(b"payload", destination).unwrap();
            let mut bytes = [0; 64];
            let (n, source, local) = receive(&listener, &mut bytes).unwrap();
            assert_eq!(local.ip, destination.ip());
            send(&listener, &bytes[..n], source, local).unwrap();
            let (n, source) = peer.recv_from(&mut bytes).unwrap();
            assert_eq!(source, destination);
            assert_eq!(&bytes[..n], b"payload");
        }
    }
}
