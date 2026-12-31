import Foundation
import Unkernel

// Minimal runnable Swift CLI showcasing unkernel-rs via UniFFI:
// 1. Air-gapped Linux 7.x micro-VM boot with a :cow 9P workspace mount
// 2. Unified diff inspection + explicit commit to host directory
// 3. ~40 ms live fork + portable KWSNAP1 checkpoint save & restore

let fm = FileManager.default
let workDir = fm.temporaryDirectory.appendingPathComponent("unkernel-swift-\(UUID().uuidString)")
try fm.createDirectory(at: workDir, withIntermediateDirectories: true)
defer { try? fm.removeItem(at: workDir) }

let seedFile = workDir.appendingPathComponent("hello.txt")
try "hello from Swift host\n".write(to: seedFile, atomically: true, encoding: .utf8)

let info = doctorInfo(cacheDir: nil)
print("unkernel-rs v\(info.version) (kernel \(info.unkernelVersion)) on \(info.os)/\(info.arch)")

var opts = defaultVmOptions()
opts.mounts = ["\(workDir.path):/work:cow"]

let vm = try UnkernelVm.boot(options: opts, approval: nil, audit: nil)
defer { vm.shutdown() }

let res = try vm.shell(
    script: "uname -a && echo 'staged by guest' >> /work/hello.txt && echo 'draft' > /work/new.txt",
    user: nil,
    timeoutMs: 15_000
)
print(res.stdoutText)

let diff = try vm.workspaceDiff(guestPath: "/work")
print("Staged :cow diff (+\(diff.created.count) ~\(diff.modified.count) -\(diff.deleted.count)):")
print(diff.unifiedDiff)

_ = try vm.commitWorkspace(guestPath: "/work")
print("Committed to host: \(try String(contentsOf: seedFile, encoding: .utf8))")

// Live fork + portable KWSNAP1 checkpoint (clear 9P mounts on restore)
var restoreCfg = defaultRestoreConfig()
restoreCfg.mounts = []
restoreCfg.offline = true

let forked = try vm.fork(restore: restoreCfg)
defer { forked.shutdown() }
print("Forked VM uname:", try forked.shell(script: "uname -r", user: nil, timeoutMs: 15_000).stdoutText.trimmingCharacters(in: .whitespacesAndNewlines))

let snap = try vm.ramSnapshot()
let kwsnapPath = workDir.appendingPathComponent("warm.kwsnap").path
try snap.saveKwsnap(path: kwsnapPath)
let restored = try UnkernelRamSnapshot.load(path: kwsnapPath).restore(restore: restoreCfg)
defer { restored.shutdown() }
print("Restored KWSNAP1 (\(snap.savedBytes()) bytes):", try restored.shell(script: "echo RESTORED_OK", user: nil, timeoutMs: 15_000).stdoutText.trimmingCharacters(in: .whitespacesAndNewlines))
