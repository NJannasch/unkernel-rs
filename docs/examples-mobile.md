# Android, Kotlin & Swift Examples

Copy-pasteable starters for unrooted Android (Termux, Python PEP 738, Kotlin APK) and Swift (macOS/iOS).

## 1. Termux CLI (Android, No Root)

```bash
# Basic air-gapped command
unkernel-rs exec -- uname -a

# Interactive Debian shell with 512 MiB RAM (avoids guest OOM during apt/dpkg)
unkernel-rs shell --distro debian --mem 512

# Run an OCI/Docker image without dockerd
unkernel-rs exec --net --image alpine:3.21 -- cat /etc/os-release

# Mount a Termux folder in draft mode (:cow) or dynamic read-write (:rw)
unkernel-rs exec -m "$HOME/project:/work:cow" --show-diff -- sh -c 'ls -la /work'

# Run a local script inside the VM via --stdin (or fetch a guest recipe script)
unkernel-rs exec --stdin -- sh < ./my-script.sh
curl -fsSLO https://raw.githubusercontent.com/NJannasch/unkernel-rs/main/scripts/guest/alpine-openrc.sh
unkernel-rs exec --distro alpine --net --disk ./alpine.img -u root -e EXTRA_PKGS=dropbear --stdin -- sh < ./alpine-openrc.sh

# Free cached distro & OCI images on tight phone storage
unkernel-rs cache status
unkernel-rs cache clear
```

## 2. Python on Android (PEP 738 / Python 3.13+)

```python
import unkernel_rs

with unkernel_rs.Vm(memory_mib=256) as vm:
    print(vm.exec(["uname", "-a"]).stdout_text)
```

## 3. Kotlin (Android APK via UniFFI `dev.unkernel.uniffi`)

### Basic Command Execution

```kotlin
import dev.unkernel.uniffi.*
import java.io.File

// Always give Android apps a private 0700 homeDir for the HMAC-signed .cwasm cache
val homeDir = File(context.filesDir, "uk-home").apply {
    mkdirs()
    setReadable(true, true)
    setWritable(true, true)
    setExecutable(true, true)
}

val opts = defaultVmOptions().copy(
    memoryMib = 256u,
    homeDir = homeDir.absolutePath,
)

val vm = UnkernelVm.boot(opts, null, null)
try {
    val res = vm.exec(listOf("uname", "-a"), null, 15_000u)
    println(res.stdoutText)
} finally {
    vm.shutdown()
    vm.close()
}
```

### `:cow` Workspace, Freeze-on-Ask Dialog & Live `fork()`

```kotlin
import dev.unkernel.uniffi.*
import java.io.File

val opts = defaultVmOptions().copy(
    memoryMib = 256u,
    homeDir = homeDir.absolutePath,
    mounts = listOf("${File(context.filesDir, "work").absolutePath}:/work:cow"),
    net = true,
    allowHosts = listOf("api.github.com"),
    askNet = true,
    freezeOnAsk = true,
)

val approval = object : ApprovalDelegate {
    override fun onApproval(prompt: ApprovalPrompt): ApprovalAction {
        // Guest Linux kernel & clock stay frozen while you prompt the user!
        return if (prompt.target.contains("api.github.com")) {
            ApprovalAction.ALLOW_ONCE
        } else {
            ApprovalAction.DENY_ONCE
        }
    }
}

val vm = UnkernelVm.boot(opts, approval, null)
try {
    val res = vm.shell("echo hi > /work/out.txt && cat /work/out.txt", null, 15_000u)
    println(res.stdoutText)
    println(vm.workspaceDiff("/work").unifiedDiff)

    // ~40 ms live branch
    val branch = vm.fork(defaultRestoreConfig().copy(mounts = emptyList()))
    println(branch.shell("uname -sr", null, 15_000u).stdoutText)
    branch.shutdown()
} finally {
    vm.shutdown()
    vm.close()
}
```

See the full Material 3 APK demo in [`examples/android-kotlin/`](https://github.com/NJannasch/unkernel-rs/tree/main/examples/android-kotlin).

## 4. Swift (macOS / iOS via UniFFI `Unkernel`)

```swift
import Unkernel

var opts = defaultVmOptions()
opts.mounts = ["./repo:/work:cow"]

let vm = try UnkernelVm.boot(options: opts, approval: nil, audit: nil)
defer { vm.shutdown() }

let res = try vm.shell(script: "uname -a && echo hi > /work/out.txt", user: nil, timeoutMs: 15_000)
print(res.stdoutText)
print(try vm.workspaceDiff(guestPath: "/work").unifiedDiff)

let snap = try vm.ramSnapshot()
try snap.saveKwsnap(path: "warm.kwsnap")
```

See [Advanced Recipes](recipes.md) for Termux-X11 (`DISPLAY=10.0.2.2:0`), `podman`/`dockerd` on Android/Kotlin/Swift, OpenRC/systemd, and growing `--disk`, plus [Android, Kotlin & Swift Guide](android-and-mobile.md) for build scripts, full `VmOptions` reference, and troubleshooting.
