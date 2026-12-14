use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=bpf/relay.c");
    let target = Command::new("gcc")
        .arg("-dumpmachine")
        .output()
        .expect("run gcc");
    assert!(target.status.success(), "gcc -dumpmachine failed");
    let arch = std::str::from_utf8(&target.stdout).unwrap().trim();
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("relay.o");
    let status = Command::new("clang")
        .args(["-target", "bpfel", "-O2", "-g", "-fdebug-compilation-dir=."])
        .arg(format!("-I/usr/include/{arch}"))
        .args(["-c", "bpf/relay.c", "-o"])
        .arg(out)
        .status()
        .expect("run clang with BPF support");
    assert!(status.success(), "cannot compile bpf/relay.c");
}
