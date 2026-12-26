import socket
import ssl
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import unkernel_rs


def test_exec_shell_env_stdin_and_vmi():
    with unkernel_rs.Vm(cpus=2) as vm:
        assert vm.timings.cpus == 2
        assert vm.exec(["nproc"]).stdout_text.strip() == "2"
        res = vm.exec(["uname", "-a"])
        assert res.ok
        assert res.exit_code == 0
        assert "Linux unkernel" in res.stdout_text

        res2 = vm.shell(
            'echo "$GREETING:$(cat)"',
            env={"GREETING": "hello"},
            stdin=b"world",
        )
        assert res2.ok
        assert res2.stdout_text.strip() == "hello:world"

        procs = vm.active_processes()
        assert len(procs) >= 1
        assert vm.timings.total_boot_ms > 0


def test_cow_workspace_snapshot_and_counterfactual_branching():
    with tempfile.TemporaryDirectory() as tmp:
        host_dir = Path(tmp)
        (host_dir / "base.txt").write_text("initial\n")

        with unkernel_rs.Vm(mounts=[f"{host_dir}:/work:cow"]) as vm:
            r = vm.shell("echo step1 > /work/step.txt")
            assert r.ok
            snap = vm.snapshot()

            # Host is still untouched because of :cow
            assert not (host_dir / "step.txt").exists()

            with snap.branch() as branch_a, snap.branch() as branch_b:
                assert branch_a.shell("echo fix_a >> /work/step.txt").ok
                assert branch_b.shell("echo fix_b >> /work/step.txt").ok

                diff_a = branch_a.workspace_diff("/work")
                assert "step.txt" in diff_a.created
                assert branch_a.read_workspace_file("/work", "step.txt") == b"step1\nfix_a\n"
                assert branch_b.read_workspace_file("/work", "step.txt") == b"step1\nfix_b\n"

                # Commit only branch_a
                branch_a.commit_workspace("/work")

        assert (host_dir / "step.txt").read_text() == "step1\nfix_a\n"


def test_vmi_tls_and_python_audit_callback():
    body = b"Local HTTPS response\n"

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    events = []
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(Path(__file__).with_name("loopback-test.pem"))
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with unkernel_rs.Vm(
                net=True,
                allow_lan=True,
                vmi_tls=True,
                on_audit=events.append,
            ) as vm:
                res = vm.shell(
                    f"wget -T 10 -qO- --no-check-certificate https://10.0.2.2:{server.server_port}/"
                )
                assert res.ok, res.stderr_text
                assert res.stdout == body
        finally:
            server.shutdown()
            worker.join()

    decrypted = [e for e in events if e.get("event") == "net.tls_decrypted"]
    assert any(e.get("method") == "vmi" and e.get("direction") == "tx" for e in decrypted)
    assert any(e.get("method") == "vmi" and e.get("direction") == "rx" for e in decrypted)


def test_freeze_on_ask_approval_callback():
    seen_requests = []

    def decide(req):
        seen_requests.append(req)
        return "deny_once"

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        with unkernel_rs.Vm(
            net=True,
            allow_lan=True,
            ask_net=True,
            freeze_on_ask=True,
            on_approval=decide,
        ) as vm:
            res = vm.shell(f"wget -T 5 -qO- http://10.0.2.2:{port}/")
            assert not res.ok

    assert any(r.get("kind") == "net_connect" for r in seen_requests)


def test_manual_approval_while_exec_is_running():
    with tempfile.TemporaryDirectory() as workspace, unkernel_rs.Vm(
        mounts=[f"{workspace}:/work:cow"],
        ask_fs_write=True,
        freeze_on_ask=True,
    ) as vm, ThreadPoolExecutor(max_workers=1) as executor:
        command = executor.submit(vm.shell, "mkdir /work/staged-dir", timeout_ms=10_000)
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            requests = vm.pending_approvals()
            if requests:
                assert vm.resolve_approval(requests[0]["approval_id"], "allow_once")
                break
            time.sleep(0.01)
        else:
            raise AssertionError("Guest command did not publish its approval request")
        result = command.result(timeout=3)
        assert result.ok, result.stderr_text
        assert "staged-dir" in vm.workspace_diff("/work").created


def test_inbound_tcp_port_forward_http():
    import time
    import urllib.request

    with unkernel_rs.Vm(port_forwards=["127.0.0.1:18091:8000"]) as vm:
        r = vm.shell(
            '(printf "HTTP/1.1 200 OK\\r\\nContent-Length: 14\\r\\n\\r\\nHELLO_WASM_VM\\n" '
            "| nc -l -p 8000 >/dev/null 2>&1) &",
            user="root",
        )
        assert r.ok
        time.sleep(0.1)
        body = urllib.request.urlopen("http://127.0.0.1:18091/", timeout=10).read().decode().strip()
        assert body == "HELLO_WASM_VM"


def test_mcp_stdio_cli_roundtrip():
    import json
    import subprocess
    import sys

    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "vm_exec", "arguments": {"command": "echo MCP_PY_OK && uname -s"}},
        },
    ]
    proc = subprocess.run(
        [sys.executable, "-m", "unkernel_rs.mcp"],
        input="\n".join(json.dumps(r) for r in reqs) + "\n",
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    lines = [json.loads(line) for line in proc.stdout.strip().splitlines() if line.strip()]
    assert len(lines) == 3
    assert lines[0]["result"]["serverInfo"]["name"] == "unkernel-rs"
    assert any(t["name"] == "vm_branch_exec" for t in lines[1]["result"]["tools"])
    body = json.loads(lines[2]["result"]["content"][0]["text"])
    assert body["ok"] is True
    assert "MCP_PY_OK" in body["stdout"]
    assert "Linux" in body["stdout"]


def test_portable_snapshot_save_load_and_branch():
    with tempfile.TemporaryDirectory() as tmp:
        host_dir = Path(tmp) / "work"
        host_dir.mkdir()
        (host_dir / "seed.txt").write_text("seed\n")
        snap_file = Path(tmp) / "checkpoint.uksnap"

        with unkernel_rs.Vm(mounts=[f"{host_dir}:/work:cow"]) as vm:
            assert vm.shell("echo portable_state > /work/saved.txt").ok
            snap = vm.snapshot()
            snap.save(str(snap_file))

        assert snap_file.exists() and snap_file.stat().st_size > 0
        assert not (host_dir / "saved.txt").exists()

        with pytest.raises(RuntimeError, match="configured :cow mount"):
            unkernel_rs.VmSnapshot.load(str(snap_file))
        reloaded = unkernel_rs.VmSnapshot.load(str(snap_file), mounts=[f"{host_dir}:/work:cow"])
        with reloaded.branch() as branch:
            r = branch.shell("cat /work/saved.txt")
            assert r.ok
            assert r.stdout_text.strip() == "portable_state"


def test_ram_checkpoint_uses_local_resource_limits(tmp_path):
    checkpoint = str(tmp_path / "state.ukram")
    with unkernel_rs.Vm(memory_mib=128, offline=True) as vm:
        assert vm.shell("echo checkpoint > /tmp/marker").ok
        vm.ram_snapshot().save(checkpoint)

    with pytest.raises(RuntimeError, match="configured CPU or memory limit"):
        unkernel_rs.RamSnapshot.load(checkpoint, memory_mib=64)
    with pytest.raises(RuntimeError, match="matching locally selected kernel"):
        unkernel_rs.RamSnapshot.load(checkpoint, kernel_version="another-version")
    with unkernel_rs.RamSnapshot.load(checkpoint, cpus=1, memory_mib=128).restore() as restored:
        assert restored.shell("cat /tmp/marker").stdout_text.strip() == "checkpoint"


def test_empty_allow_hosts_denies_all_egress():
    events = []
    with unkernel_rs.Vm(
        net=True,
        allow_hosts=[],
        audit=True,
        on_audit=events.append,
    ) as vm:
        vm.shell("wget -T 2 -qO- http://example.com 2>/dev/null || true; nc -w 2 1.1.1.1 443 2>/dev/null || true")

    net_events = [e for e in events if str(e.get("event", "")).startswith("net.")]
    assert net_events, "expected audited blocked net events"
    assert all(e.get("decision") != "allow" for e in net_events), f"unexpected allow: {net_events}"
    assert any(e.get("event") == "net.dns" and e.get("domain") == "example.com" and e.get("decision") == "deny_allowlist" for e in net_events)
    assert any(e.get("event") == "net.connect" and e.get("ip") == "1.1.1.1" and e.get("decision") == "deny_allowlist" for e in net_events)


def test_time_warp_on_vm_and_snapshot_branch():
    import time

    with unkernel_rs.Vm(time_warp=True) as vm:
        t0 = time.monotonic()
        r = vm.shell("a=$(cut -d' ' -f1 /proc/uptime); sleep 60; b=$(cut -d' ' -f1 /proc/uptime); echo \"$a $b\"")
        wall = time.monotonic() - t0
        assert r.ok
        a, b = map(float, r.stdout_text.strip().split())
        assert b - a >= 55.0
        assert wall < 10.0
        snap = vm.snapshot()

    with snap.branch(time_warp=True) as branch:
        t0 = time.monotonic()
        r = branch.shell("a=$(cut -d' ' -f1 /proc/uptime); sleep 45; b=$(cut -d' ' -f1 /proc/uptime); echo \"$a $b\"")
        wall = time.monotonic() - t0
        assert r.ok
        a, b = map(float, r.stdout_text.strip().split())
        assert b - a >= 40.0
        assert wall < 10.0


def test_vm_and_pool_drop_with_audit_callback_do_not_deadlock_gil():
    import gc

    vm_events = []
    vm = unkernel_rs.Vm(on_audit=vm_events.append)
    assert vm.exec(["true"]).ok
    snap = vm.snapshot()
    del vm
    gc.collect()
    assert any(e.get("event") == "proc.exec" for e in vm_events)

    pool_events = []
    pool = snap.warm_pool(1, on_audit=pool_events.append)
    del pool
    gc.collect()


def test_port_forwards_keep_outbound_egress_blocked_by_default():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        host_port = sock.getsockname()[1]

    events = []
    with unkernel_rs.Vm(
        port_forwards=[f"127.0.0.1:{host_port}:8000"],
        audit=True,
        on_audit=events.append,
    ) as vm:
        vm.shell(
            "wget -T 2 -qO- http://example.com 2>/dev/null || true; "
            "nc -w 2 1.1.1.1 443 2>/dev/null || true"
        )

    net_events = [e for e in events if str(e.get("event", "")).startswith("net.")]
    assert net_events, "expected audited blocked outbound network events"
    assert all(e.get("decision") != "allow" for e in net_events), f"unexpected allow: {net_events}"
    assert any(
        e.get("event") == "net.dns"
        and e.get("domain") == "example.com"
        and e.get("decision") == "deny_allowlist"
        for e in net_events
    )
    assert any(
        e.get("event") == "net.connect"
        and e.get("ip") == "1.1.1.1"
        and e.get("decision") == "deny_allowlist"
        for e in net_events
    )


def test_snapshot_branch_preserves_parent_allow_hosts():
    with unkernel_rs.Vm(
        net=True,
        allow_hosts=["allowed.invalid"],
    ) as parent:
        snap = parent.snapshot()

    audit_events = []
    with snap.branch(on_audit=audit_events.append) as branch:
        branch.shell("wget -T 2 -qO- http://blocked.invalid/ 2>/dev/null || true")

    assert any(
        e.get("event") == "net.dns"
        and e.get("domain") == "blocked.invalid"
        and e.get("decision") == "deny_allowlist"
        for e in audit_events
    ), f"expected parent allow_hosts on audit-overridden branch, got: {audit_events}"

    tls_events = []
    with snap.branch(vmi_tls=True, on_audit=tls_events.append) as branch_tls:
        branch_tls.shell("wget -T 2 -qO- http://blocked.invalid/ 2>/dev/null || true")

    assert any(
        e.get("event") == "net.dns"
        and e.get("domain") == "blocked.invalid"
        and e.get("decision") == "deny_allowlist"
        for e in tls_events
    ), f"expected parent allow_hosts on vmi_tls-overridden branch, got: {tls_events}"


def test_vm_fork_and_kwsnap_roundtrip(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    (work / "hello.txt").write_text("line1\nline2\n")

    with unkernel_rs.Vm(offline=True) as parent:
        assert parent.shell("echo base-py > /tmp/state.txt").ok

        with parent.fork() as child1, parent.fork() as child2:
            assert child1.shell("cat /tmp/state.txt").stdout_text.strip() == "base-py"
            assert child1.shell("echo child-py > /tmp/state.txt").ok
            rng1 = child1.shell("head -c 32 /dev/urandom | sha256sum").stdout_text.strip()
            rng2 = child2.shell("head -c 32 /dev/urandom | sha256sum").stdout_text.strip()
            assert rng1 != rng2, "forked VMs must not share guest /dev/urandom output"

        assert parent.shell("cat /tmp/state.txt").stdout_text.strip() == "base-py"

        kwsnap_path = tmp_path / "live.kwsnap"
        snap = parent.ram_snapshot()
        assert snap.cpus == 1
        snap.save_kwsnap(str(kwsnap_path))

    assert kwsnap_path.read_bytes().startswith(b"KWSNAP1\n")
    reloaded = unkernel_rs.RamSnapshot.load(str(kwsnap_path))
    with reloaded.restore(mounts=[f"{work}:/work:cow"]) as restored:
        assert restored.shell("cat /tmp/state.txt").stdout_text.strip() == "base-py"
        assert restored.shell("printf 'line1\\nline2-edited\\n' > /work/hello.txt").ok
        patch = restored.workspace_diff_unified("/work")
        assert "--- a/hello.txt" in patch
        assert "-line2\n+line2-edited" in patch
