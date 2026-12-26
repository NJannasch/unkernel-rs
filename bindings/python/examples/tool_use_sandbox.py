"""Drop-in Zero-Docker Code Execution Tool for LLM / AI Agent Frameworks.

Works cleanly as a tool function for OpenAI Agents SDK, Anthropic tool use,
PydanticAI, LangGraph, or CrewAI — zero Docker daemon, zero KVM, zero root.

Pattern:
- Warm up a base VM once and capture a live `RamSnapshot` in memory (or save it
  to disk as `.ukram` / `KWSNAP1` for cross-process reuse).
- Every tool call restores a fresh isolated micro-VM in ~40 ms (`snap.restore`),
  runs the model's command inside a hard timeout + optional `--sinkhole` trap,
  and returns structured stdout/stderr/exit_code/unified diff.

Run:
    pip install unkernel-rs
    python bindings/python/examples/tool_use_sandbox.py
"""

from pathlib import Path
import tempfile
import unkernel_rs


class AgentSandboxTool:
    """Reusable ~40 ms sandbox backed by a single warm RamSnapshot."""

    def __init__(self, *, image: str | None = None, sinkhole: bool = False) -> None:
        self.sinkhole = sinkhole
        with unkernel_rs.Vm(image=image, sandbox=True) as warm:
            warm.shell("mkdir -p /tmp/scratch")
            self._snapshot = warm.ram_snapshot()

    def run_bash(
        self,
        command: str,
        *,
        workspace: str | None = None,
        timeout_ms: int = 10_000,
    ) -> dict:
        mounts = [f"{workspace}:/work:cow"] if workspace else None
        with self._snapshot.restore(
            mounts=mounts,
            sinkhole=self.sinkhole,
            vm_timeout_ms=timeout_ms + 5_000,
        ) as vm:
            res = vm.shell(command, cwd="/work" if workspace else "/tmp/scratch", timeout_ms=timeout_ms)
            patch = vm.workspace_diff_unified("/work") if workspace else ""
            return {
                "ok": res.ok,
                "exit_code": res.exit_code,
                "stdout": res.stdout_text,
                "stderr": res.stderr_text,
                "patch": patch,
            }


def main() -> None:
    tool = AgentSandboxTool(sinkhole=True)

    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "notes.txt").write_text("todo: write tests\n")

        # Simulate two independent LLM tool calls against the same warm snapshot
        r1 = tool.run_bash("echo 'done: tests pass' >> /work/notes.txt && uname -sr", workspace=tmp)
        r2 = tool.run_bash("ls /work && cat /work/notes.txt", workspace=tmp)

        print("Tool call 1 (staged patch, host untouched):")
        print(r1["stdout"].strip())
        print(r1["patch"])

        print("Tool call 2 (clean fresh restore, sees original host file):")
        print(r2["stdout"].strip())


if __name__ == "__main__":
    main()
