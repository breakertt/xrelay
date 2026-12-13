//! Linux UDP sockets preserve datagram boundaries and never fragment outer packets.
use anyhow::Result;
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    os::fd::AsRawFd,
};

pub fn socket(addr: SocketAddr) -> Result<UdpSocket> {
    let s = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    let (level, option, value) = if addr.is_ipv4() {
        (
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_DO,
        )
    } else {
        (
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            libc::IPV6_PMTUDISC_DO,
        )
    };
    // The descriptor remains live. setsockopt reads one initialized integer.
    let rc = unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            level,
            option,
            (&value as *const i32).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let (level, option) = if addr.is_ipv4() {
        (libc::IPPROTO_IP, libc::IP_PKTINFO)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
    };
    let enabled: i32 = 1;
    if unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            level,
            option,
            (&enabled as *const i32).cast(),
            std::mem::size_of_val(&enabled) as _,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    s.bind(&addr.into())?;
    s.set_nonblocking(true)?;
    Ok(s.into())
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

// cmsghdr requires machine-word alignment, which a byte array does not provide.
#[repr(C)]
struct Ancillary([usize; 16]);

pub fn receive(socket: &UdpSocket, bytes: &mut [u8]) -> io::Result<(usize, SocketAddr, Local)> {
    let mut address = socket2::SockAddrStorage::zeroed();
    let mut control = Ancillary([0; 16]);
    let mut iov = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name =
        unsafe { address.view_as::<libc::sockaddr_storage>() as *mut libc::sockaddr_storage }
            .cast();
    msg.msg_namelen = std::mem::size_of_val(&address) as _;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.0.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&control) as _;
    let n = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0 {
        return Err(io::Error::other("truncated UDP message"));
    }
    let peer = unsafe { socket2::SockAddr::new(address, msg.msg_namelen) }
        .as_socket()
        .ok_or_else(|| io::Error::other("non-IP peer"))?;
    let mut local = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let offset = cmsg as usize - msg.msg_control as usize;
            let length = (*cmsg).cmsg_len as usize;
            if length < libc::CMSG_LEN(0) as usize
                || length > (msg.msg_controllen as usize).saturating_sub(offset)
            {
                return Err(io::Error::other("invalid UDP ancillary length"));
            }
            if (*cmsg).cmsg_level == libc::IPPROTO_IP
                && (*cmsg).cmsg_type == libc::IP_PKTINFO
                && length >= libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as _) as usize
            {
                let info =
                    std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::in_pktinfo>());
                local = Some(Local {
                    ip: Ipv4Addr::from(info.ipi_addr.s_addr.to_ne_bytes()).into(),
                    interface: info.ipi_ifindex as u32,
                });
            } else if (*cmsg).cmsg_level == libc::IPPROTO_IPV6
                && (*cmsg).cmsg_type == libc::IPV6_PKTINFO
                && length >= libc::CMSG_LEN(std::mem::size_of::<libc::in6_pktinfo>() as _) as usize
            {
                let info =
                    std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::in6_pktinfo>());
                local = Some(Local {
                    ip: Ipv6Addr::from(info.ipi6_addr.s6_addr).into(),
                    interface: info.ipi6_ifindex,
                });
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    Ok((
        n as usize,
        peer,
        local.ok_or_else(|| io::Error::other("missing UDP pktinfo"))?,
    ))
}

pub fn send(socket: &UdpSocket, bytes: &[u8], peer: SocketAddr, local: Local) -> io::Result<usize> {
    let address = socket2::SockAddr::from(peer);
    let mut control = Ancillary([0; 16]);
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr() as *mut _,
        iov_len: bytes.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = address.as_ptr() as *mut _;
    msg.msg_namelen = address.len();
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.0.as_mut_ptr().cast();
    unsafe {
        let header = msg.msg_control.cast::<libc::cmsghdr>();
        match local.ip {
            IpAddr::V4(ip) => {
                msg.msg_controllen =
                    libc::CMSG_SPACE(std::mem::size_of::<libc::in_pktinfo>() as _) as _;
                (*header).cmsg_level = libc::IPPROTO_IP;
                (*header).cmsg_type = libc::IP_PKTINFO;
                (*header).cmsg_len =
                    libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as _) as _;
                let info = libc::in_pktinfo {
                    ipi_ifindex: local.interface as _,
                    ipi_spec_dst: libc::in_addr {
                        s_addr: u32::from_ne_bytes(ip.octets()),
                    },
                    ipi_addr: libc::in_addr { s_addr: 0 },
                };
                std::ptr::write(libc::CMSG_DATA(header).cast::<libc::in_pktinfo>(), info);
            }
            IpAddr::V6(ip) => {
                msg.msg_controllen =
                    libc::CMSG_SPACE(std::mem::size_of::<libc::in6_pktinfo>() as _) as _;
                (*header).cmsg_level = libc::IPPROTO_IPV6;
                (*header).cmsg_type = libc::IPV6_PKTINFO;
                (*header).cmsg_len =
                    libc::CMSG_LEN(std::mem::size_of::<libc::in6_pktinfo>() as _) as _;
                let info = libc::in6_pktinfo {
                    ipi6_ifindex: local.interface,
                    ipi6_addr: libc::in6_addr {
                        s6_addr: ip.octets(),
                    },
                };
                std::ptr::write(libc::CMSG_DATA(header).cast::<libc::in6_pktinfo>(), info);
            }
        }
    }
    let n = unsafe { libc::sendmsg(socket.as_raw_fd(), &msg, 0) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

/// Read assigned interface addresses. Never infer authorization from a DNS answer.
pub fn addresses(interfaces: &[String]) -> io::Result<Vec<Local>> {
    let mut head = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut result = vec![];
    let mut current = head;
    unsafe {
        while !current.is_null() {
            let item = &*current;
            let name = std::ffi::CStr::from_ptr(item.ifa_name).to_string_lossy();
            if !item.ifa_addr.is_null()
                && (interfaces.is_empty() || interfaces.iter().any(|v| v == &name))
            {
                let ip = match (*item.ifa_addr).sa_family as i32 {
                    libc::AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                        (*(item.ifa_addr.cast::<libc::sockaddr_in>()))
                            .sin_addr
                            .s_addr
                            .to_ne_bytes(),
                    ))),
                    libc::AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(
                        (*(item.ifa_addr.cast::<libc::sockaddr_in6>()))
                            .sin6_addr
                            .s6_addr,
                    ))),
                    _ => None,
                };
                if let Some(ip) = ip {
                    result.push(Local {
                        ip,
                        interface: libc::if_nametoindex(item.ifa_name),
                    });
                }
            }
            current = item.ifa_next;
        }
        libc::freeifaddrs(head);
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
    pub errors: u64,
    pub queue_drops: u64,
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
