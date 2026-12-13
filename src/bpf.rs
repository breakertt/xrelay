//! BPF object ownership, map ABI and tuple installation live at this boundary.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    net::{IpAddr, SocketAddr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::Command,
};

#[repr(C)]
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
#[derive(Default)]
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
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    }
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}
fn syscall(cmd: u32, attr: &[u8]) -> Result<i32> {
    let rc = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr.as_ptr(), attr.len()) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(rc as i32)
}
struct Map(OwnedFd);
impl Map {
    fn open(path: &Path) -> Result<Self> {
        let path = CString::new(path.as_os_str().as_encoded_bytes())?;
        let mut attr = [0u8; 16];
        attr[..8].copy_from_slice(&(path.as_ptr() as u64).to_ne_bytes());
        let fd = syscall(7, &attr)?;
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }
    fn checked(path: &Path, name: &str) -> Result<Self> {
        let map = Self::open(path)?;
        map.validate(name)?;
        Ok(map)
    }
    fn info(&self) -> Result<MapInfo> {
        let mut bytes = [0u32; 24];
        let mut attr = [0u8; 16];
        attr[..4].copy_from_slice(&self.0.as_raw_fd().to_ne_bytes());
        attr[4..8].copy_from_slice(&(std::mem::size_of_val(&bytes) as u32).to_ne_bytes());
        attr[8..16].copy_from_slice(&(bytes.as_mut_ptr() as u64).to_ne_bytes());
        syscall(15, &attr).context("read loaded BPF map ABI")?;
        Ok(MapInfo {
            kind: bytes[0],
            id: bytes[1],
            key: bytes[2],
            value: bytes[3],
            maximum: bytes[4],
        })
    }
    fn validate(&self, name: &str) -> Result<MapInfo> {
        let info = self.info()?;
        let (_, kind, key, value, maximum) =
            MAPS.iter().find(|m| m.0 == name).context("unknown map")?;
        ensure!((info.kind, info.key, info.value, info.maximum) == (*kind, *key, *value, *maximum),
            "BPF map ABI mismatch for {name}: type/key/value/max = {}/{}/{}/{}, expected {kind}/{key}/{value}/{maximum}",
            info.kind, info.key, info.value, info.maximum);
        Ok(info)
    }
    fn operation<K, V>(&self, cmd: u32, key: &K, value: *mut V, flags: u64) -> Result<()> {
        let mut attr = [0u8; 32];
        attr[..4].copy_from_slice(&self.0.as_raw_fd().to_ne_bytes());
        attr[8..16].copy_from_slice(&(key as *const K as u64).to_ne_bytes());
        attr[16..24].copy_from_slice(&(value as u64).to_ne_bytes());
        attr[24..32].copy_from_slice(&flags.to_ne_bytes());
        syscall(cmd, &attr)?;
        Ok(())
    }
    fn set<K, V>(&self, key: &K, value: &V) -> Result<()> {
        self.operation(2, key, value as *const V as *mut V, 0)
    }
    fn delete<K>(&self, key: &K) -> Result<()> {
        self.operation::<K, u8>(3, key, std::ptr::null_mut(), 0)
    }
}
// Linux BPF map types and layouts are checked on actual kernel map descriptors.
const MAPS: [(&str, u32, u32, u32, u32); 4] = [
    ("flows", 1, 44, 48, 8192),
    ("gate", 2, 4, 8, 1),
    ("stats", 2, 4, 32, 1),
    ("listeners", 1, size_of::<ListenerKey>() as u32, 4, 128),
];
struct MapInfo {
    kind: u32,
    id: u32,
    key: u32,
    value: u32,
    maximum: u32,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ownership {
    root: PathBuf,
    program: u64,
    maps: Vec<(String, u32)>,
    interfaces: Vec<(String, u32)>,
}
/// The lock and durable ownership record stay outside bpffs. Never unlink the lock inode.
pub struct Owner {
    _lock: File,
    record: PathBuf,
    root: PathBuf,
}
impl Owner {
    pub fn acquire(runtime: &Path, root: &Path) -> Result<Self> {
        ensure!(
            runtime.is_absolute() && root.is_absolute(),
            "runtime and pin directories must be absolute"
        );
        std::fs::create_dir_all(runtime)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(runtime.join("owner.lock"))?;
        ensure!(
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
            "another relay owns this runtime directory"
        );
        let owner = Self {
            _lock: lock,
            record: runtime.join("owner.json"),
            root: root.into(),
        };
        if root.exists() {
            let record: Ownership = serde_json::from_slice(
                &std::fs::read(&owner.record)
                    .context("refuse unknown BPF pins without ownership metadata")?,
            )?;
            owner.recover(&record)?;
        } else if owner.record.exists() {
            // A missing pin set can follow a bpffs remount. Never detach an unverified attachment.
            let record: Ownership = serde_json::from_slice(&std::fs::read(&owner.record)?)?;
            ensure!(record.root == owner.root, "ownership pin directory changed");
            ensure!(
                record
                    .interfaces
                    .iter()
                    .all(|(name, _)| attachment(name).is_ok_and(|(_, id)| id.is_none())),
                "pins missing while an interface has an XDP program"
            );
            std::fs::remove_file(&owner.record)?;
        }
        Ok(owner)
    }
    fn save(&self, program: u64, interfaces: &[String]) -> Result<()> {
        let record = Ownership {
            root: self.root.clone(),
            program,
            maps: MAPS
                .iter()
                .map(|(name, ..)| {
                    Ok((
                        (*name).into(),
                        Map::open(&self.root.join("maps").join(name))?
                            .validate(name)?
                            .id,
                    ))
                })
                .collect::<Result<_>>()?,
            interfaces: interfaces
                .iter()
                .map(|name| Ok((name.clone(), attachment(name)?.0)))
                .collect::<Result<_>>()?,
        };
        let temporary = self.record.with_extension("pending");
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temporary)?;
        serde_json::to_writer(&file, &record)?;
        file.sync_all()?;
        std::fs::rename(temporary, &self.record)?;
        File::open(self.record.parent().unwrap())?.sync_all()?;
        Ok(())
    }
    fn recover(&self, record: &Ownership) -> Result<()> {
        ensure!(record.root == self.root, "ownership pin directory changed");
        exact_entries(&self.root, &["maps", "program"])?;
        exact_entries(&self.root.join("maps"), &MAPS.map(|m| m.0))?;
        ensure!(
            program_id(&self.root)? == record.program,
            "foreign pinned BPF program"
        );
        ensure!(
            record.maps.len() == MAPS.len(),
            "incomplete map ownership metadata"
        );
        for (name, ..) in MAPS {
            let info = Map::open(&self.root.join("maps").join(name))?.validate(name)?;
            ensure!(
                record
                    .maps
                    .iter()
                    .filter(|(n, id)| n == name && *id == info.id)
                    .count()
                    == 1,
                "foreign pinned BPF map {name}"
            );
        }
        // Complete all refusal checks before closing the gate or detaching anything.
        for (name, index) in &record.interfaces {
            let (current, id) = attachment(name)?;
            ensure!(
                current == *index && id.is_none_or(|id| id == record.program),
                "foreign XDP attachment on {name}"
            );
        }
        Map::open(&self.root.join("maps/gate"))?.set(&0u32, &0u64)?;
        for (name, _) in &record.interfaces {
            if attachment(name)?.1 == Some(record.program) {
                detach(&self.root, name)?;
            }
        }
        unpin(&self.root);
        ensure!(!self.root.exists(), "stale pin cleanup failed");
        std::fs::remove_file(&self.record)?;
        eprintln!("recovered owned stale XDP attachment; fresh authentication required");
        Ok(())
    }
    fn clear(&self) {
        if let Err(e) = std::fs::remove_file(&self.record) {
            if e.kind() != std::io::ErrorKind::NotFound {
                eprintln!("remove ownership metadata: {e}");
            }
        }
    }
}
fn exact_entries(path: &Path, expected: &[&str]) -> Result<()> {
    let mut names = std::fs::read_dir(path)?
        .map(|e| Ok(e?.file_name()))
        .collect::<Result<Vec<_>>>()?;
    names.sort();
    let mut wanted: Vec<_> = expected.iter().map(std::ffi::OsString::from).collect();
    wanted.sort();
    ensure!(
        names == wanted,
        "refuse unknown BPF pin set at {}",
        path.display()
    );
    Ok(())
}
fn attachment(interface: &str) -> Result<(u32, Option<u64>)> {
    let output = Command::new("ip")
        .args(["-j", "-d", "link", "show", "dev", interface])
        .output()?;
    ensure!(output.status.success(), "read XDP interface {interface}");
    let links: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let link = links.get(0).context("missing interface")?;
    let index = link
        .get("ifindex")
        .and_then(|i| i.as_u64())
        .context("interface index")? as u32;
    let id = link.pointer("/xdp/prog/id").and_then(|i| i.as_u64());
    ensure!(
        id.is_some()
            || link
                .get("xdp")
                .is_none_or(|x| x.get("attached").is_none_or(|a| a == "off")),
        "unrecognized XDP attachment on {interface}"
    );
    Ok((index, id))
}
pub struct Dataplane {
    root: PathBuf,
    owner: Owner,
    interfaces: Vec<String>,
    program_id: u64,
    flows: Map,
    gate: Map,
    stats: Map,
    listeners: Map,
}
fn command(program: &str, args: &[&str]) -> Result<()> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("execute {program}"))?;
    ensure!(
        output.status.success(),
        "{program} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
impl Dataplane {
    pub fn load(
        object: &Path,
        root: &Path,
        interfaces: &[String],
        listeners: &[SocketAddr],
        owner: Owner,
    ) -> Result<Self> {
        ensure!(
            !interfaces.is_empty(),
            "configure at least one XDP interface"
        );
        for name in interfaces {
            ensure!(
                attachment(name)?.1.is_none(),
                "foreign XDP attachment on {name}"
            );
        }
        // Ownership recovery ran while holding the process lock.
        std::fs::create_dir(root).context("create unique BPF pin directory")?;
        let result = (|| {
            let maps = root.join("maps");
            std::fs::create_dir(&maps)?;
            command(
                "bpftool",
                &[
                    "prog",
                    "load",
                    object.to_str().context("object path")?,
                    root.join("program").to_str().unwrap(),
                    "type",
                    "xdp",
                    "pinmaps",
                    maps.to_str().unwrap(),
                ],
            )?;
            exact_entries(&maps, &MAPS.map(|m| m.0))?;
            let mut dp = Self {
                root: root.into(),
                owner,
                interfaces: vec![],
                program_id: program_id(root)?,
                flows: Map::checked(&maps.join("flows"), "flows")?,
                gate: Map::checked(&maps.join("gate"), "gate")?,
                stats: Map::checked(&maps.join("stats"), "stats")?,
                listeners: Map::checked(&maps.join("listeners"), "listeners")?,
            };
            dp.validate()?;
            dp.allow(false)?;
            dp.owner.save(dp.program_id, interfaces)?;
            dp.listeners(&[], listeners)?;
            for interface in interfaces {
                // ip without -force uses UPDATE_IF_NOEXIST: existing programs are never replaced.
                command(
                    "ip",
                    &[
                        "link",
                        "set",
                        "dev",
                        interface,
                        "xdpdrv",
                        "pinned",
                        root.join("program").to_str().unwrap(),
                    ],
                )?;
                dp.interfaces.push(interface.clone());
            }
            Ok(dp)
        })();
        if result.is_err() {
            unpin(root);
        }
        result
    }
    pub fn listeners(&self, old: &[SocketAddr], new: &[SocketAddr]) -> Result<()> {
        for listen in old.iter().filter(|a| !new.contains(a)) {
            self.listeners.delete(&ListenerKey::from(listen))?;
        }
        for listen in new.iter().filter(|a| !old.contains(a)) {
            self.listeners.set(&ListenerKey::from(listen), &1u32)?;
        }
        Ok(())
    }
    pub fn install(&self, forward: &Tuple, reverse: &Tuple, expires: u64) -> Result<()> {
        let reversed = |key: &Tuple| Binding {
            expires,
            src: key.dst,
            dst: key.src,
            sport: key.dport,
            dport: key.sport,
            egress_ifindex: key.ingress_ifindex,
        };
        self.flows
            .set(reverse, &reversed(forward))
            .context("install reverse binding")?;
        if let Err(e) = self.flows.set(forward, &reversed(reverse)) {
            let _ = self.flows.delete(reverse);
            return Err(e).context("install forward binding");
        }
        Ok(())
    }
    pub fn remove(&self, key: &Tuple) {
        let _ = self.flows.delete(key);
    }
    fn validate(&self) -> Result<()> {
        for (name, map) in [
            ("flows", &self.flows),
            ("gate", &self.gate),
            ("stats", &self.stats),
            ("listeners", &self.listeners),
        ] {
            map.validate(name)?;
        }
        Ok(())
    }
    pub fn allow(&self, allowed: bool) -> Result<()> {
        if allowed {
            self.validate()?;
        }
        self.gate.set(
            &0u32,
            &if allowed {
                monotonic_ns() + 3_000_000_000
            } else {
                0
            },
        )
    }
    pub fn counts(&self) -> Result<Counts> {
        let mut c = Counts::default();
        self.stats.operation(1, &0u32, &mut c, 0)?;
        Ok(c)
    }
}
fn program_id(root: &Path) -> Result<u64> {
    let output = Command::new("bpftool")
        .args(["-j", "prog", "show", "pinned"])
        .arg(root.join("program"))
        .output()?;
    ensure!(output.status.success(), "read owned BPF program ID");
    let value: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    value
        .get("id")
        .or_else(|| value.get(0).and_then(|v| v.get("id")))
        .and_then(|v| v.as_u64())
        .context("BPF program ID")
}
/// EXPECTED_FD makes detachment conditional in the kernel, including an administrative replacement race.
fn detach(root: &Path, interface: &str) -> Result<()> {
    let program = Map::open(&root.join("program"))?;
    let (index, _) = attachment(interface)?;
    let socket = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    ensure!(
        socket >= 0,
        "open XDP detach netlink socket: {}",
        std::io::Error::last_os_error()
    );
    let socket = unsafe { OwnedFd::from_raw_fd(socket) };
    let timeout = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    ensure!(
        unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&timeout as *const libc::timeval).cast(),
                std::mem::size_of_val(&timeout) as u32,
            )
        } == 0,
        "bound XDP detach acknowledgement wait"
    );
    // nlmsghdr, ifinfomsg, nested IFLA_XDP with FD, FLAGS and EXPECTED_FD.
    let mut message = [0u8; 60];
    message[..4].copy_from_slice(&60u32.to_ne_bytes());
    message[4..6].copy_from_slice(&19u16.to_ne_bytes()); // RTM_SETLINK
    message[6..8].copy_from_slice(&5u16.to_ne_bytes()); // REQUEST | ACK
    message[8..12].copy_from_slice(&1u32.to_ne_bytes());
    message[20..24].copy_from_slice(&index.to_ne_bytes());
    message[32..34].copy_from_slice(&28u16.to_ne_bytes());
    message[34..36].copy_from_slice(&(43u16 | 0x8000).to_ne_bytes()); // IFLA_XDP | NESTED
    for (offset, kind, value) in [
        (36, 1u16, -1i32),
        (44, 3, (1 << 2) | (1 << 4)),
        (52, 8, program.0.as_raw_fd()),
    ] {
        message[offset..offset + 2].copy_from_slice(&8u16.to_ne_bytes());
        message[offset + 2..offset + 4].copy_from_slice(&kind.to_ne_bytes());
        message[offset + 4..offset + 8].copy_from_slice(&value.to_ne_bytes());
    }
    let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as u16;
    let sent = unsafe {
        libc::sendto(
            socket.as_raw_fd(),
            message.as_ptr().cast(),
            message.len(),
            0,
            (&address as *const libc::sockaddr_nl).cast(),
            std::mem::size_of_val(&address) as u32,
        )
    };
    ensure!(
        sent == message.len() as isize,
        "send conditional XDP detach: {}",
        std::io::Error::last_os_error()
    );
    let mut response = [0u8; 4096];
    let size = unsafe {
        libc::recv(
            socket.as_raw_fd(),
            response.as_mut_ptr().cast(),
            response.len(),
            0,
        )
    };
    ensure!(
        size >= 20 && u16::from_ne_bytes(response[4..6].try_into()?) == 2,
        "XDP detach netlink acknowledgement"
    );
    let error = i32::from_ne_bytes(response[16..20].try_into()?);
    ensure!(
        error == 0,
        "conditional XDP detach {interface}: {}",
        std::io::Error::from_raw_os_error(-error)
    );
    Ok(())
}
fn unpin(root: &Path) {
    // These paths contain only owned kernel pins, never user data.
    if let Ok(entries) = std::fs::read_dir(root.join("maps")) {
        for entry in entries.flatten() {
            let _ = std::fs::remove_file(entry.path());
        }
    }
    let _ = std::fs::remove_dir(root.join("maps"));
    let _ = std::fs::remove_file(root.join("program"));
    let _ = std::fs::remove_dir(root);
}
impl Drop for Dataplane {
    fn drop(&mut self) {
        let _ = self.allow(false);
        for interface in &self.interfaces {
            if attachment(interface).ok().and_then(|(_, id)| id) != Some(self.program_id) {
                eprintln!("skip detach {interface}: attached program is no longer ours");
                continue;
            }
            if let Err(e) = detach(&self.root, interface) {
                eprintln!("detach {interface}: {e:#}");
            }
        }
        unpin(&self.root);
        if !self.root.exists() {
            self.owner.clear();
        }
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
            process::Stdio,
        };
        let mut source = format!("#include \"{}/bpf/relay.c\"\n", env!("CARGO_MANIFEST_DIR"));
        for (c, rust) in [
            ("sizeof(struct listener)", size_of::<ListenerKey>()),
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
