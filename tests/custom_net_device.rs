use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use unkernel_rs::{
    ExecOptions, ExecResult, MountSpec, NetDevice, NetDeviceFactory, RestoreOptions, Vm, VmConfig,
};

const BASE_MAC: [u8; 6] = [0x02, 0x55, 0x4b, 0x00, 0x00, 0x01];

/// Minimal Ethernet hub: every frame sent by one port is delivered to all other open ports.
#[derive(Default)]
struct Hub {
    ports: Mutex<Vec<Weak<HubPort>>>,
    frames: AtomicU64,
}

struct HubPort {
    hub: Arc<Hub>,
    mac: [u8; 6],
    rx: Mutex<VecDeque<Vec<u8>>>,
    raise_irq: Arc<dyn Fn() + Send + Sync>,
    closed: AtomicBool,
}

impl Hub {
    fn factory(self: &Arc<Self>, mac: [u8; 6]) -> NetDeviceFactory {
        let hub = self.clone();
        NetDeviceFactory::new(move |raise_irq| {
            let port = Arc::new(HubPort {
                hub: hub.clone(),
                mac,
                rx: Mutex::new(VecDeque::new()),
                raise_irq,
                closed: AtomicBool::new(false),
            });
            hub.ports.lock().unwrap().push(Arc::downgrade(&port));
            Ok(port as Arc<dyn NetDevice>)
        })
    }

    fn forward(&self, from: &HubPort, frame: &[u8]) {
        self.frames.fetch_add(1, Ordering::Relaxed);
        let ports: Vec<_> = self
            .ports
            .lock()
            .unwrap()
            .iter()
            .filter_map(Weak::upgrade)
            .collect();
        for port in ports {
            if std::ptr::eq(&*port, from) || port.closed.load(Ordering::SeqCst) {
                continue;
            }
            port.rx.lock().unwrap().push_back(frame.to_vec());
            (port.raise_irq)();
        }
    }
}

impl NetDevice for HubPort {
    fn mac(&self) -> [u8; 6] {
        self.mac
    }

    fn rx_len(&self) -> usize {
        self.rx.lock().unwrap().front().map_or(0, Vec::len)
    }

    fn recv_frame(&self) -> Option<Vec<u8>> {
        self.rx.lock().unwrap().pop_front()
    }

    fn send_frame(&self, frame: &[u8]) {
        if !self.closed.load(Ordering::SeqCst) {
            self.hub.forward(self, frame);
        }
    }

    fn shutdown(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.rx.lock().unwrap().clear();
    }
}

fn root_exec(vm: &Vm, script: &str) -> ExecResult {
    let mut opts = ExecOptions::shell(script);
    opts.user = Some("root".to_string());
    opts.timeout_ms = Some(20_000);
    vm.exec(&opts).expect("guest exec")
}

fn mac_str(mac: [u8; 6]) -> String {
    mac.map(|b| format!("{b:02x}")).join(":")
}

#[test]
fn ram_snapshot_clones_two_nodes_with_custom_net_device_and_mounts() {
    // The base VM boots with a custom device so the kernel probes eth0 before the snapshot.
    let base_hub = Arc::new(Hub::default());
    let captured = Arc::new(());
    let base_factory = {
        let factory = base_hub.factory(BASE_MAC);
        let captured = captured.clone();
        NetDeviceFactory::new(move |raise_irq| {
            let _ = &captured;
            factory.create(raise_irq)
        })
    };
    let base = Vm::boot(VmConfig {
        memory_mib: 128,
        offline: true,
        net_device: Some(base_factory),
        ..VmConfig::default()
    })
    .expect("boot base VM with custom net device");
    let setup = root_exec(
        &base,
        "ip link set eth0 up && ip addr add 10.0.2.10/24 dev eth0 && echo base > /tmp/role",
    );
    assert_eq!(setup.exit_code, Some(0), "{}", setup.stderr_lossy());

    let snap = base.ram_snapshot().expect("capture base RAM snapshot");
    base.shutdown();
    drop(base);
    assert_eq!(
        Arc::strong_count(&captured),
        1,
        "VM and RamSnapshot must not retain the net device factory"
    );

    let temp = tempfile::tempdir().expect("tempdir");
    let hub = Arc::new(Hub::default());
    let nodes: Vec<_> = (1..=2u8)
        .map(|n| {
            let dir = temp.path().join(format!("node{n}"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("id"), format!("node{n}\n")).unwrap();
            let mac = [0x02, 0x55, 0x4b, 0x00, 0x01, n];
            let opts = RestoreOptions::new()
                .net_device(hub.factory(mac))
                .mounts(vec![MountSpec {
                    host_path: dir,
                    guest_path: "/mnt/node".to_string(),
                    read_only: true,
                    copy_on_write: false,
                }]);
            let vm = snap.restore_with_options(opts).expect("restore clone");
            (n, mac, vm)
        })
        .collect();

    for (n, mac, vm) in &nodes {
        // Clones resume with the snapshotted guest RAM, including eth0's MAC and IP address.
        let inherited = root_exec(
            vm,
            "cat /tmp/role /sys/class/net/eth0/address && ip -4 addr show dev eth0",
        );
        let out = inherited.stdout_lossy();
        assert!(out.starts_with("base\n"), "stdout={out}");
        assert!(out.contains(&mac_str(BASE_MAC)), "stdout={out}");
        assert!(out.contains("10.0.2.10/24"), "stdout={out}");

        // Mounts given at restore are attached fresh after kw_resume.
        let id = root_exec(vm, "cat /mnt/node/id");
        assert_eq!(id.stdout_lossy(), format!("node{n}\n"));

        let reconfigure = root_exec(
            vm,
            &format!(
                "ip link set eth0 down && ip link set eth0 address {} && \
                 ip addr flush dev eth0 && ip addr add 10.0.2.2{n}/24 dev eth0 && \
                 ip link set eth0 up",
                mac_str(*mac)
            ),
        );
        assert_eq!(
            reconfigure.exit_code,
            Some(0),
            "{}",
            reconfigure.stderr_lossy()
        );
    }

    let before = hub.frames.load(Ordering::Relaxed);
    let ping = root_exec(&nodes[0].2, "ping -c 2 -W 2 10.0.2.22");
    assert_eq!(
        ping.exit_code,
        Some(0),
        "stdout={} stderr={}",
        ping.stdout_lossy(),
        ping.stderr_lossy()
    );
    assert!(ping.stdout_lossy().contains("0% packet loss"));
    assert!(
        hub.frames.load(Ordering::Relaxed) >= before + 4,
        "expected ARP and ICMP frames through the custom NetDevice"
    );

    for (_, _, vm) in nodes {
        vm.shutdown();
    }
}
