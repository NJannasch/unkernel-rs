from typing import Any, Callable, Optional, Sequence, Union

DEFAULT_UNKERNEL_VERSION: str

def default_cache_dir() -> str: ...
def run_mcp_stdio(
    *,
    memory_mib: int = 128,
    cpus: int = 1,
    distro: Optional[str] = "alpine",
    distro_file: Optional[str] = None,
    bundle_file: Optional[str] = None,
    cache_dir: Optional[str] = None,
    unkernel_version: Optional[str] = None,
    offline: bool = False,
    no_disk_cache: bool = False,
    jit: bool = True,
    mounts: Optional[Sequence[str]] = None,
    data_disk: Optional[str] = None,
    data_disk_ro: bool = False,
    data_disk_snapshot: bool = False,
    net: bool = False,
    allow_lan: bool = False,
    allow_hosts: Optional[Sequence[str]] = None,
    port_forwards: Optional[Sequence[str]] = None,
    vmi_tls: bool = False,
    tls_keylog: Optional[str] = None,
    mitm_tls: bool = False,
    mitm_insecure_upstream: bool = False,
    sandbox: bool = False,
    require_sandbox: bool = False,
    snapshot_dir: Optional[str] = None,
) -> None: ...

class ExecResult:
    @property
    def stdout(self) -> bytes: ...
    @property
    def stderr(self) -> bytes: ...
    @property
    def stdout_text(self) -> str: ...
    @property
    def stderr_text(self) -> str: ...
    @property
    def exit_code(self) -> Optional[int]: ...
    @property
    def signal(self) -> Optional[int]: ...
    @property
    def pid(self) -> int: ...
    @property
    def ok(self) -> bool: ...

class WorkspaceDiff:
    @property
    def guest_path(self) -> str: ...
    @property
    def created(self) -> list[str]: ...
    @property
    def modified(self) -> list[str]: ...
    @property
    def deleted(self) -> list[str]: ...
    @property
    def is_empty(self) -> bool: ...

class ProcInfo:
    @property
    def pid(self) -> int: ...
    @property
    def tgid(self) -> int: ...
    @property
    def ppid(self) -> int: ...
    @property
    def comm(self) -> str: ...

class BootTimings:
    @property
    def cpus(self) -> int: ...
    @property
    def module_load_ms(self) -> int: ...
    @property
    def from_cwasm_cache(self) -> bool: ...
    @property
    def ready_ms(self) -> int: ...
    @property
    def total_boot_ms(self) -> int: ...
    @property
    def peak_rss_mib(self) -> float: ...

AuditCallback = Callable[[dict[str, Any]], Any]
ApprovalCallback = Callable[[dict[str, Any]], Union[str, bool]]

class VmSnapshot:
    def save(self, path: str) -> None: ...
    @staticmethod
    def load(
        path: str, *, mounts: Optional[Sequence[str]] = None, data_disk: Optional[str] = None,
        bundle_file: Optional[str] = None, distro_file: Optional[str] = None,
        image: Optional[str] = None, cpus: int = 1, memory_mib: int = 128,
        kernel_version: Optional[str] = None,
    ) -> "VmSnapshot": ...
    def branch(
        self,
        *,
        net: Optional[bool] = None,
        allow_lan: Optional[bool] = None,
        allow_hosts: Optional[Sequence[str]] = None,
        port_forwards: Optional[Sequence[str]] = None,
        vmi_tls: Optional[bool] = None,
        tls_keylog: Optional[str] = None,
        mitm_tls: Optional[bool] = None,
        mitm_insecure_upstream: Optional[bool] = None,
        sinkhole: Optional[bool] = None,
        audit: Optional[bool] = None,
        audit_file: Optional[str] = None,
        on_audit: Optional[AuditCallback] = None,
        ask_net: Optional[bool] = None,
        ask_fs_write: Optional[bool] = None,
        ask_sensitive_read: Optional[bool] = None,
        freeze_on_ask: Optional[bool] = None,
        on_approval: Optional[ApprovalCallback] = None,
        time_warp: Optional[bool] = None,
    ) -> "Vm": ...
    def warm_pool(
        self,
        size: int = 2,
        *,
        net: Optional[bool] = None,
        allow_lan: Optional[bool] = None,
        allow_hosts: Optional[Sequence[str]] = None,
        port_forwards: Optional[Sequence[str]] = None,
        vmi_tls: Optional[bool] = None,
        tls_keylog: Optional[str] = None,
        mitm_tls: Optional[bool] = None,
        mitm_insecure_upstream: Optional[bool] = None,
        sinkhole: Optional[bool] = None,
        audit: Optional[bool] = None,
        audit_file: Optional[str] = None,
        on_audit: Optional[AuditCallback] = None,
        ask_net: Optional[bool] = None,
        ask_fs_write: Optional[bool] = None,
        ask_sensitive_read: Optional[bool] = None,
        freeze_on_ask: Optional[bool] = None,
        on_approval: Optional[ApprovalCallback] = None,
        time_warp: Optional[bool] = None,
    ) -> "VmPool": ...

class VmPool:
    def acquire(self) -> "Vm": ...
    @property
    def available(self) -> int: ...
    @property
    def target_size(self) -> int: ...
    def shutdown(self) -> None: ...
    def __enter__(self) -> "VmPool": ...
    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None: ...

class RamSnapshot:
    @property
    def memory_bytes(self) -> int: ...
    @property
    def saved_bytes(self) -> int: ...
    @property
    def cpus(self) -> int: ...
    @property
    def kernel_fingerprint(self) -> Optional[str]: ...
    def save(self, path: str) -> None: ...
    def save_kwsnap(self, path: str) -> None: ...
    @staticmethod
    def load(
        path: str, *, bundle_file: Optional[str] = None, distro_file: Optional[str] = None,
        kernel_version: Optional[str] = None, cpus: int = 16, memory_mib: int = 2048,
    ) -> "RamSnapshot": ...
    def restore(
        self,
        *,
        mounts: Optional[Sequence[str]] = None,
        net: Optional[bool] = None,
        allow_lan: Optional[bool] = None,
        allow_hosts: Optional[Sequence[str]] = None,
        sinkhole: Optional[bool] = None,
        offline: Optional[bool] = None,
        vm_timeout_ms: Optional[int] = None,
    ) -> "Vm": ...
    def diff(self, after: "RamSnapshot") -> dict[str, Any]: ...

def diff_ram_files(path_a: str, path_b: str) -> dict[str, Any]: ...

class TimelineRecorder:
    def __init__(
        self,
        dir: str,
        *,
        max_steps: int = 10,
        max_bytes: int = 67_108_864,
        max_metadata_entries: int = 500,
    ) -> None: ...
    def record_step(
        self,
        vm: "Vm",
        *,
        kind: str = "manual",
        label: str = "",
        cmd: Optional[str] = None,
        exit_code: Optional[int] = None,
        duration_ms: int = 0,
        stdout: str = "",
        stderr: str = "",
        capture_ram: bool = True,
    ) -> dict[str, Any]: ...
    def steps(self) -> list[dict[str, Any]]: ...
    def get_step(self, step: int) -> Optional[dict[str, Any]]: ...
    def stats(self) -> dict[str, Any]: ...
    def ram_snapshot_path(self, step: int) -> str: ...
    def prune(self, keep_newest: int) -> list[int]: ...
    def diff_steps(self, step_a: int, step_b: int) -> dict[str, Any]: ...

class VsockStream:
    def read(self, max_bytes: int = 4096, *, timeout_ms: Optional[int] = None) -> bytes: ...
    def write(self, data: bytes, *, timeout_ms: Optional[int] = None) -> int: ...
    def shutdown_write(self) -> None: ...
    def close(self) -> None: ...
    def __enter__(self) -> "VsockStream": ...
    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None: ...

class Vm:
    def __init__(
        self,
        *,
        memory_mib: int = 128,
        cpus: int = 1,
        distro: Optional[str] = "alpine",
        distro_file: Optional[str] = None,
        image: Optional[str] = None,
        bundle_file: Optional[str] = None,
        cache_dir: Optional[str] = None,
        unkernel_version: Optional[str] = None,
        offline: bool = False,
        rebuild_cache: bool = False,
        no_disk_cache: bool = False,
        jit: bool = True,
        mounts: Optional[Sequence[str]] = None,
        data_disk: Optional[str] = None,
        data_disk_ro: bool = False,
        data_disk_snapshot: bool = False,
        net: bool = False,
        allow_lan: bool = False,
        allow_hosts: Optional[Sequence[str]] = None,
        port_forwards: Optional[Sequence[str]] = None,
        vmi_tls: bool = False,
        tls_keylog: Optional[str] = None,
        mitm_tls: bool = False,
        mitm_insecure_upstream: bool = False,
        sinkhole: bool = False,
        audit: bool = False,
        audit_file: Optional[str] = None,
        on_audit: Optional[AuditCallback] = None,
        ask_net: bool = False,
        ask_fs_write: bool = False,
        ask_sensitive_read: bool = False,
        freeze_on_ask: bool = False,
        on_approval: Optional[ApprovalCallback] = None,
        vm_timeout_ms: Optional[int] = None,
        time_warp: bool = False,
        sandbox: bool = False,
        require_sandbox: bool = False,
        forward_console: bool = False,
        tcp_console: Optional[str] = None,
    ) -> None: ...
    def __enter__(self) -> "Vm": ...
    def __exit__(self, exc_type: Any, exc_value: Any, traceback: Any) -> None: ...
    def exec(
        self,
        cmd: Sequence[str],
        *,
        cwd: Optional[str] = None,
        user: Optional[str] = None,
        env: Optional[dict[str, str]] = None,
        stdin: Optional[bytes] = None,
        timeout_ms: Optional[int] = 30_000,
    ) -> ExecResult: ...
    def shell(
        self,
        command: str,
        *,
        cwd: Optional[str] = None,
        user: Optional[str] = None,
        env: Optional[dict[str, str]] = None,
        stdin: Optional[bytes] = None,
        timeout_ms: Optional[int] = 30_000,
    ) -> ExecResult: ...
    def mount(self, host_path: str, guest_path: str, *, read_only: bool = False) -> None: ...
    def mount_cow(self, host_path: str, guest_path: str) -> None: ...
    def snapshot(self) -> VmSnapshot: ...
    def ram_snapshot(self) -> RamSnapshot: ...
    def fork(
        self,
        *,
        mounts: Optional[Sequence[str]] = None,
        net: Optional[bool] = None,
        allow_lan: Optional[bool] = None,
        allow_hosts: Optional[Sequence[str]] = None,
        sinkhole: Optional[bool] = None,
        offline: Optional[bool] = None,
        vm_timeout_ms: Optional[int] = None,
    ) -> "Vm": ...
    def connect_tcp(self, port: int, *, timeout_ms: int = 5000) -> VsockStream: ...
    def vsock_connect(self, port: int, *, timeout_ms: int = 5000) -> VsockStream: ...
    def workspace_diff(self, guest_path: str) -> WorkspaceDiff: ...
    def workspace_diff_unified(self, guest_path: str) -> str: ...
    def diff_all_workspaces(self) -> list[WorkspaceDiff]: ...
    def read_workspace_file(self, guest_path: str, rel_path: str) -> Optional[bytes]: ...
    def commit_workspace(self, guest_path: str) -> WorkspaceDiff: ...
    def discard_workspace(self, guest_path: str) -> None: ...
    def active_processes(self) -> list[ProcInfo]: ...
    def current_process(self) -> Optional[ProcInfo]: ...
    def pause(self) -> bool: ...
    def resume(self) -> Optional[int]: ...
    @property
    def is_paused(self) -> bool: ...
    def pending_approvals(self) -> list[dict[str, Any]]: ...
    def resolve_approval(self, approval_id: int, decision: str) -> bool: ...
    @property
    def timings(self) -> BootTimings: ...
    @property
    def mitm_ca_pem(self) -> Optional[str]: ...
    @property
    def timed_out(self) -> bool: ...
    def shutdown(self) -> None: ...
