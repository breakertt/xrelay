//! BPF object ownership, map ABI and tuple installation live at this boundary.
use anyhow::{ensure, Context, Result};
use aya::{
    maps::{Array, HashMap, Map, MapData},
    programs::Xdp,
    Ebpf, Pod,
};
use nix::{
    net::if_::if_nametoindex,
    sys::time::TimeValLike,
    time::{clock_gettime, ClockId},
};
use std::{
    net::{IpAddr, SocketAddr},
    os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
};

#[repr(C)]
#[derive(Clone, Copy)]
struct ListenerKey {
    family: u32,
    ip: [u8; 16],
    port: u16,
    reserved: u16,
}

impl From<&SocketAddr> for ListenerKey {
    fn from(addr: &SocketAddr) -> Self {
        let (family, ip) = address(addr.ip());
        Self {
            family,
            ip,
            port: addr.port().to_be(),
            reserved: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Tuple {
    family: u32,
    src: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
    ingress_ifindex: u32,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Binding {
    expires: u64,
    src: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
    egress_ifindex: u32,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Counts {
    pub packets: u64,
    pub bytes: u64,
    pub denied: u64,
    pub route_errors: u64,
}
fn address(ip: IpAddr) -> (u32, [u8; 16]) {
    let mut bytes = [0; 16];
    match ip {
        IpAddr::V4(v) => {
            bytes[..4].copy_from_slice(&v.octets());
            (2, bytes)
        }
        IpAddr::V6(v) => (10, v.octets()),
    }
}
impl Tuple {
    /// Forward authorization includes the interface that received the proof.
    pub fn forward(src: SocketAddr, dst: SocketAddr, ingress_ifindex: u32) -> Self {
        assert_ne!(
            ingress_ifindex, 0,
            "forward key requires an ingress interface"
        );
        Self::new(src, dst, ingress_ifindex)
    }
    /// A reserved NAT socket is globally unique. Return packets can enter any interface.
    pub fn reverse(src: SocketAddr, dst: SocketAddr) -> Self {
        Self::new(src, dst, 0)
    }
    fn new(src: SocketAddr, dst: SocketAddr, ingress_ifindex: u32) -> Self {
        Self {
            family: address(src.ip()).0,
            src: address(src.ip()).1,
            dst: address(dst.ip()).1,
            sport: src.port().to_be(),
            dport: dst.port().to_be(),
            ingress_ifindex,
        }
    }
}
pub fn monotonic_ns() -> u64 {
    clock_gettime(ClockId::CLOCK_MONOTONIC)
        .expect("CLOCK_MONOTONIC")
        .num_nanoseconds() as u64
}

// SAFETY: these repr(C) records contain only integers and byte arrays,
// have no padding, and accept every bit pattern. See the C ABI test.
unsafe impl Pod for ListenerKey {}
unsafe impl Pod for Tuple {}
unsafe impl Pod for Binding {}
unsafe impl Pod for Counts {}

// Require a link FD. Aya's Xdp::attach can fall back to a persistent
// netlink attachment on EINVAL, which would outlive a killed relay.
fn attach(program: &Xdp, name: &str) -> Result<OwnedFd> {
    // link_create: prog_fd, target_ifindex, BPF_XDP, XDP_FLAGS_DRV_MODE.
    let attr = [
        program.fd()?.as_fd().as_raw_fd() as u32,
        if_nametoindex(name)?,
        37,
        4,
    ];
    // SAFETY: BPF_LINK_CREATE reads exactly the four words above and
    // returns a fresh close-on-exec descriptor on success.
    let fd = unsafe { libc::syscall(libc::SYS_bpf, 28, attr.as_ptr(), size_of_val(&attr)) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("attach native XDP to {name}"));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

pub struct Dataplane {
    links: Vec<OwnedFd>,
    flows: HashMap<MapData, Tuple, Binding>,
    listeners: HashMap<MapData, ListenerKey, u32>,
    gate: Array<MapData, u64>,
    stats: Array<MapData, Counts>,
}
impl Dataplane {
    pub fn load(interfaces: &[String], listeners: &[SocketAddr]) -> Result<Self> {
        ensure!(
            !interfaces.is_empty(),
            "configure at least one XDP interface"
        );
        let mut bpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/relay.o"
        )))?;
        // Typed conversion checks map kind and key/value sizes. Also reject
        // LRU maps (which could evict live bindings) and capacity changes.
        let mut take = |name: &str, capacity| -> Result<Map> {
            let map = bpf
                .take_map(name)
                .with_context(|| format!("missing BPF map {name}"))?;
            let data = match &map {
                Map::Array(data) | Map::HashMap(data) => data,
                _ => anyhow::bail!("unexpected BPF map type for {name}"),
            };
            ensure!(
                data.info()?.max_entries() == capacity,
                "wrong capacity for {name}"
            );
            Ok(map)
        };
        let mut dp = Self {
            links: Vec::new(),
            flows: take("flows", 8192)?.try_into()?,
            listeners: take("listeners", 128)?.try_into()?,
            gate: take("gate", 1)?.try_into()?,
            stats: take("stats", 1)?.try_into()?,
        };
        ensure!(bpf.maps().next().is_none(), "unexpected extra BPF map");
        let program: &mut Xdp = bpf
            .program_mut("xrelay")
            .context("missing xrelay program")?
            .try_into()?;
        program.load()?;
        dp.listeners(&[], listeners)?;
        for interface in interfaces {
            dp.links.push(attach(program, interface)?);
        }
        Ok(dp)
    }
    pub fn listeners(&mut self, old: &[SocketAddr], new: &[SocketAddr]) -> Result<()> {
        for listen in old.iter().filter(|a| !new.contains(a)) {
            self.listeners.remove(&ListenerKey::from(listen))?;
        }
        for listen in new.iter().filter(|a| !old.contains(a)) {
            self.listeners.insert(&ListenerKey::from(listen), &1, 0)?;
        }
        Ok(())
    }
    pub fn install(&mut self, forward: &Tuple, reverse: &Tuple, expires: u64) -> Result<()> {
        let reversed = |key: &Tuple| Binding {
            expires,
            src: key.dst,
            dst: key.src,
            sport: key.dport,
            dport: key.sport,
            egress_ifindex: key.ingress_ifindex,
        };
        self.flows
            .insert(reverse, &reversed(forward), 0)
            .context("install reverse binding")?;
        if let Err(e) = self.flows.insert(forward, &reversed(reverse), 0) {
            let _ = self.flows.remove(reverse);
            return Err(e).context("install forward binding");
        }
        Ok(())
    }
    pub fn remove(&mut self, key: &Tuple) {
        let _ = self.flows.remove(key);
    }
    pub fn allow(&mut self, allowed: bool) -> Result<()> {
        let until = if allowed {
            monotonic_ns() + 3_000_000_000
        } else {
            0
        };
        Ok(self.gate.set(0, &until, 0)?)
    }
    pub fn counts(&self) -> Result<Counts> {
        Ok(self.stats.get(&0, 0)?)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn forward_owners_differ_and_reverse_identity_uses_unique_nat_socket() {
        let peer = "192.0.2.1:40000".parse().unwrap();
        let local = "192.0.2.2:443".parse().unwrap();
        let a = Tuple::forward(peer, local, 2);
        let b = Tuple::forward(peer, local, 3);
        assert_ne!(a, b);
        assert_eq!(a.ingress_ifindex, 2);
        let reverse = Tuple::reverse(local, peer);
        assert_eq!(reverse.ingress_ifindex, 0);
        assert_ne!(
            reverse,
            Tuple::reverse(local, "192.0.2.1:40001".parse().unwrap())
        );
    }
    #[test]
    fn rust_and_c_map_layouts_match() {
        use std::{
            io::Write,
            mem::{offset_of, size_of},
            process::{Command, Stdio},
        };
        let mut source = format!("#include \"{}/bpf/relay.c\"\n", env!("CARGO_MANIFEST_DIR"));
        for (c, rust) in [
            ("sizeof(struct listener)", size_of::<ListenerKey>()),
            ("sizeof(struct counts)", size_of::<Counts>()),
            (
                "__builtin_offsetof(struct listener, port)",
                offset_of!(ListenerKey, port),
            ),
            ("sizeof(struct tuple)", size_of::<Tuple>()),
            (
                "__builtin_offsetof(struct tuple, family)",
                offset_of!(Tuple, family),
            ),
            (
                "__builtin_offsetof(struct tuple, src)",
                offset_of!(Tuple, src),
            ),
            (
                "__builtin_offsetof(struct tuple, dst)",
                offset_of!(Tuple, dst),
            ),
            (
                "__builtin_offsetof(struct tuple, sport)",
                offset_of!(Tuple, sport),
            ),
            (
                "__builtin_offsetof(struct tuple, dport)",
                offset_of!(Tuple, dport),
            ),
            (
                "__builtin_offsetof(struct tuple, ingress_ifindex)",
                offset_of!(Tuple, ingress_ifindex),
            ),
            ("sizeof(struct binding)", size_of::<Binding>()),
            (
                "__builtin_offsetof(struct binding, expires)",
                offset_of!(Binding, expires),
            ),
            (
                "__builtin_offsetof(struct binding, src)",
                offset_of!(Binding, src),
            ),
            (
                "__builtin_offsetof(struct binding, dst)",
                offset_of!(Binding, dst),
            ),
            (
                "__builtin_offsetof(struct binding, sport)",
                offset_of!(Binding, sport),
            ),
            (
                "__builtin_offsetof(struct binding, dport)",
                offset_of!(Binding, dport),
            ),
            (
                "__builtin_offsetof(struct binding, egress_ifindex)",
                offset_of!(Binding, egress_ifindex),
            ),
        ] {
            source.push_str(&format!(
                "_Static_assert({c} == {rust}, \"Rust/C ABI mismatch\");\n"
            ));
        }
        let mut child = Command::new("clang")
            .args(["-fsyntax-only", "-Werror", "-x", "c", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(source.as_bytes())
            .unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    #[test]
    fn map_abi() {
        assert_eq!(std::mem::size_of::<ListenerKey>(), 24);
        assert_eq!(std::mem::size_of::<Tuple>(), 44);
        assert_eq!(std::mem::size_of::<Binding>(), 48);
    }
}
