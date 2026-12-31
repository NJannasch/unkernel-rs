# Swift CLI Example (`unkernel-rs` UniFFI)

Minimal runnable macOS Swift CLI demonstrating `UnkernelVm`, draft `:cow` diffs/commit, `fork()`, and portable `KWSNAP1` checkpoints.

## Build & Run (macOS arm64)

```bash
# 1. Build libunkernel_uniffi.a and generate Swift bindings (once)
cd bindings/uniffi
./scripts/build-swift.sh

# 2. Run the Swift CLI example
cd examples/swift-cli
swift run -Xlinker -L../../target/aarch64-apple-darwin/release -Xlinker -lunkernel_uniffi
```
