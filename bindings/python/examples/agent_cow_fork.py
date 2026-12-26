"""AI Agent Counterfactual Branching with :cow Workspaces & 1-Line vm.fork().

Demonstrates how a coding agent can:
1. Boot one air-gapped Linux micro-VM (zero Docker, zero KVM, zero root).
2. Fork two independent live candidate VMs in ~40 ms via `vm.fork()`, each with
   its own isolated Copy-on-Write (`:cow`) view of the host repo and freshly
   reseeded guest `/dev/urandom`.
3. Test two competing fixes, inspect unified diff patches without touching host
   files, and commit only the passing branch.

Run:
    pip install unkernel-rs
    python bindings/python/examples/agent_cow_fork.py
"""

from pathlib import Path
import tempfile
import unkernel_rs


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "repo"
        repo.mkdir()
        (repo / "calc.sh").write_text("#!/bin/sh\necho $((2 + 3))\n")

        with unkernel_rs.Vm(sandbox=True) as base:
            # Shared warm state in RAM is inherited by every fork()
            base.shell("echo 'agent-session-1' > /tmp/session.id")

            # Fork two independent live VMs in ~40 ms with isolated :cow mounts
            mount = f"{repo}:/work:cow"
            with base.fork(mounts=[mount]) as branch_a, base.fork(mounts=[mount]) as branch_b:
                # Candidate A: broken edit
                branch_a.shell("printf '#!/bin/sh\\necho $((2 + 99))\\n' > /work/calc.sh")
                out_a = branch_a.shell("sh /work/calc.sh").stdout_text.strip()

                # Candidate B: passing edit
                branch_b.shell("printf '#!/bin/sh\\necho $((2 + 2))\\n' > /work/calc.sh")
                out_b = branch_b.shell("sh /work/calc.sh").stdout_text.strip()

                print(f"Branch A output: {out_a!r}  (discarded)")
                print(f"Branch B output: {out_b!r}  (selected)\n")

                # Review unified diff before touching the host directory
                print("=== Branch B unified patch ===")
                print(branch_b.workspace_diff_unified("/work"))

                # Host file is still untouched until commit_workspace()
                assert "2 + 3" in (repo / "calc.sh").read_text()

                if out_b == "4":
                    branch_b.commit_workspace("/work")

        print("=== Committed host file ===")
        print((repo / "calc.sh").read_text())


if __name__ == "__main__":
    main()
