# Examples Overview

Pick your stack for progressive, copy-pasteable recipes starting from basic air-gapped command execution through `:cow` mounts, live `fork()`, OCI images, Freeze-on-Ask, and MCP sandboxing.

> **Air-gapped by default:** Every VM starts with **zero outbound network access** and **zero host mounts** until you explicitly opt in.

| Stack | Guide | What's Inside |
| --- | --- | --- |
| **CLI & MCP** | **[CLI Examples](examples-cli.md)** | Basic `exec` / `shell`, `:cow` mounts & diffs, `--allow-host` & `--secret`, OCI `--image`, `cache clear`, `checkpoint`/`--from`/`join`, `--sinkhole`, `audit-pkg`, `replay`, `wrap-mcp` |
| **Python** | **[Python Examples](examples-python.md)** | Basic `Vm.exec()` / `shell()`, `:cow` diffs & `.uksnap` branching, ~40 ms `vm.fork()` & `KWSNAP1`, SSH/port forwarding, zero-MITM VMI TLS, Freeze-on-Ask, `VmPool`, `unkernel-mcp` |
| **Rust** | **[Rust Examples](examples-rust.md)** | Basic `Vm::boot` + `ExecOptions`, `:cow` workspaces, `fork()` + `KWSNAP1` + `VmPool`, Freeze-on-Ask & SharedMemory VMI (`active_processes`), runnable `cargo run --example` list |
| **Android, Kotlin & Swift** | **[Mobile Examples](examples-mobile.md)** | Unrooted Termux CLI, Android PEP 738 Python, Kotlin APK (`UnkernelVm`, `0700` `homeDir`, Freeze-on-Ask, `fork()`), and Swift macOS/iOS |
| **Advanced Recipes** | **[Recipes & Cookbook](recipes.md)** | Collapsible multi-language guides for `dockerd` / `docker compose`, daemonless `podman`, OpenRC & Debian `systemd`, Termux-X11 / VNC GUIs, and growing `--disk` past 4 GiB |

For exhaustive flag and API tables, see [CLI Reference](cli.md), [Python Bindings](python.md), and [Android, Kotlin & Swift Guide](android-and-mobile.md).
