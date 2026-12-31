use jni::JNIEnv;
use jni::objects::{JClass, JString};
use jni::sys::jstring;
use std::path::PathBuf;
use std::time::Instant;
use unkernel_rs::{ExecOptions, MountSpec, NetConfig, Vm, VmConfig};

fn run_demo(app_home: String, cache_dir: String, work_dir: String) -> Result<String, String> {
    let mut out = String::new();
    let selinux = std::fs::read_to_string("/proc/self/attr/current")
        .unwrap_or_else(|e| format!("unavailable ({e})"))
        .trim_end_matches('\0')
        .trim()
        .to_string();
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    out.push_str(&format!("SELinux: {selinux} (uid={uid})\n"));

    // Point HOME/TMPDIR at the app's private 0700 directory so unkernel-rs can store its
    // HMAC-authenticated .cwasm AOT cache securely inside the Android app sandbox.
    // SAFETY: called on the dedicated VM worker thread before booting the VM.
    unsafe {
        std::env::set_var("HOME", &app_home);
        std::env::set_var("TMPDIR", &app_home);
    }

    let mount = MountSpec::parse(&format!("{work_dir}:/work:cow"))
        .map_err(|e| format!("mount parse: {e}"))?;

    // 1. First boot (downloads & SHA-256 verifies pinned kernel/Alpine if cache is empty,
    //    then compiles & caches the HMAC-signed .cwasm image).
    let t0 = Instant::now();
    let vm = Vm::boot(VmConfig {
        cache_dir: Some(PathBuf::from(&cache_dir)),
        mounts: vec![mount],
        ..VmConfig::default()
    })
    .map_err(|e| format!("cold boot failed: {e}"))?;
    let cold_ms = t0.elapsed().as_millis();

    let res = vm
        .exec(&ExecOptions::shell(
            "uname -a && id && grep PRETTY_NAME /etc/os-release && cat /work/orig.txt && echo apk-staged > /work/from_apk.txt",
        ))
        .map_err(|e| format!("exec failed: {e}"))?;
    let diff = vm
        .workspace_diff_unified("/work")
        .map_err(|e| format!("diff failed: {e}"))?;
    let host_untouched = !PathBuf::from(&work_dir).join("from_apk.txt").exists();
    drop(vm);

    out.push_str(&format!(
        "Cold boot: {cold_ms} ms | exit={:?} | host_untouched={host_untouched}\n",
        res.exit_code
    ));
    out.push_str(&res.stdout_lossy());
    out.push_str(&format!(
        "CoW unified diff ({} bytes):\n{diff}\n",
        diff.len()
    ));

    // 2. Warm offline boot reusing the cached .cwasm image.
    let t1 = Instant::now();
    let vm2 = Vm::boot(VmConfig {
        cache_dir: Some(PathBuf::from(&cache_dir)),
        offline: true,
        ..VmConfig::default()
    })
    .map_err(|e| format!("warm boot failed: {e}"))?;
    let res2 = vm2
        .exec(&ExecOptions::shell("echo WARM_APK_OK"))
        .map_err(|e| format!("warm exec failed: {e}"))?;
    let warm_ms = t1.elapsed().as_millis();
    drop(vm2);
    out.push_str(&format!(
        "Warm boot + exec: {warm_ms} ms ({})\n",
        res2.stdout_lossy().trim()
    ));

    // 3. Explicit opt-in domain-allowlisted HTTPS egress (air-gapped by default above).
    let vm3 = Vm::boot(VmConfig {
        cache_dir: Some(PathBuf::from(&cache_dir)),
        offline: true,
        net: NetConfig {
            enabled: true,
            allow_hosts: vec!["example.com".to_string()],
            ..NetConfig::default()
        },
        ..VmConfig::default()
    })
    .map_err(|e| format!("net boot failed: {e}"))?;
    let res3 = vm3
        .exec(&ExecOptions::shell(
            "wget -T 8 -qO- https://example.com | grep -o '<title>[^<]*</title>'",
        ))
        .map_err(|e| format!("net exec failed: {e}"))?;
    out.push_str(&format!(
        "Allowlisted HTTPS (example.com): {}\n",
        res3.stdout_lossy().trim()
    ));

    Ok(out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_unkernel_demo_MainActivity_runUnkernelVm<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    app_home: JString<'local>,
    cache_dir: JString<'local>,
    work_dir: JString<'local>,
) -> jstring {
    let get = |env: &mut JNIEnv<'local>, s: JString<'local>| -> Result<String, String> {
        env.get_string(&s)
            .map(Into::into)
            .map_err(|e| e.to_string())
    };
    let result = (|| {
        let h = get(&mut env, app_home)?;
        let c = get(&mut env, cache_dir)?;
        let w = get(&mut env, work_dir)?;
        run_demo(h, c, w)
    })();
    let text = match result {
        Ok(ok) => format!("PASS\n{ok}"),
        Err(err) => format!("FAIL\n{err}"),
    };
    env.new_string(text).expect("new_string").into_raw()
}
