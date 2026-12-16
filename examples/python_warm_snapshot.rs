//! Park a Python worker on AF_VSOCK and restore it into independent pooled VMs.
//!
//! Run `cargo run --release --example python_warm_snapshot`. Initial setup fetches
//! the kernel and installs Python from Alpine repositories. Restores use local
//! artifacts and disable host-side guest networking.
//!
//! Live RAM clones preserve the guest PID and userspace random state. A worker
//! must reinitialize any state it needs to be unique before handling requests.
//! This includes Python's `random`, OpenSSL state used by `ssl.RAND_bytes`,
//! `tempfile`'s name generator, and any initialized `numpy.random.default_rng()`.
//! The unchanged PID means library fork detection may skip reseeding. This example
//! uses a deterministic workload and does not use those generators.

use std::io::{BufRead, BufReader, Write};
use std::time::{Duration, Instant};
use unkernel_rs::{ExecOptions, NetConfig, RestoreOptions, Vm, VmConfig, VmPool};

const PORT: u32 = 2026;
const WORKER: &str = r#"
import json
import os
import socket

with socket.socket(getattr(socket, "AF_VSOCK", 40), socket.SOCK_STREAM) as listener:
    listener.bind((getattr(socket, "VMADDR_CID_ANY", 0xffffffff), 2026))
    listener.listen()
    open("/tmp/python-ready", "w").close()
    while True:
        conn, _ = listener.accept()
        with conn, conn.makefile("rb") as request:
            if request.readline(16) == b"sum\n":
                result = {"pid": os.getpid(), "sum": sum(i*i for i in range(100))}
                conn.sendall(json.dumps(result).encode() + b"\n")
"#;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let vm = Vm::boot(VmConfig {
        memory_mib: 256,
        net: NetConfig {
            enabled: true,
            ..NetConfig::default()
        },
        ..VmConfig::default()
    })?;
    let mut setup = ExecOptions::shell(
        "set -e
         apk add --no-cache python3
         cat > /tmp/worker.py
         nohup python3 /tmp/worker.py </dev/null >/tmp/worker.log 2>&1 &
         for i in $(seq 1 200); do
             if [ -f /tmp/python-ready ]; then exit 0; fi
             sleep 0.1
         done
         cat /tmp/worker.log >&2
         exit 1",
    );
    setup.user = Some("root".into());
    setup.stdin = Some(WORKER.as_bytes().to_vec());
    setup.timeout_ms = Some(120_000);
    let result = vm.exec(&setup)?;
    if result.exit_code != Some(0) {
        return Err(format!("Python worker setup failed: {}", result.stderr_lossy()).into());
    }

    let snapshot = vm.ram_snapshot()?;
    vm.shutdown();
    let opts = RestoreOptions::new()
        .offline(true)
        .net(NetConfig::default());

    let t_direct = Instant::now();
    let direct = snapshot.restore_with_options(opts.clone())?;
    let direct_ms = t_direct.elapsed().as_secs_f64() * 1000.0;
    direct.shutdown();
    println!("direct restore: {direct_ms:.2} ms");

    let pool = VmPool::from_ram_snapshot(snapshot, 2, opts)?;
    for i in 1..=2 {
        let t_acq = Instant::now();
        let vm = pool.acquire()?;
        let acq_ms = t_acq.elapsed().as_secs_f64() * 1000.0;
        let mut connection = vm.vsock_connect(PORT, Duration::from_secs(5))?;
        connection.write_all(b"sum\n")?;
        let mut response = String::new();
        BufReader::new(connection).read_line(&mut response)?;
        let reply: serde_json::Value = serde_json::from_str(&response)?;
        assert_eq!(reply["sum"], 328350);
        println!("pool acquire #{i}: {acq_ms:.3} ms -> {reply}");
    }
    Ok(())
}
