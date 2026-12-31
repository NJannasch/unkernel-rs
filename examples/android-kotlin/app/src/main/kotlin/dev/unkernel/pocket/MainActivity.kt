package dev.unkernel.pocket

import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.BackgroundColorSpan
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan
import android.util.Log
import android.view.View
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.google.android.material.button.MaterialButton
import com.google.android.material.button.MaterialButtonToggleGroup
import com.google.android.material.chip.Chip
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.materialswitch.MaterialSwitch
import com.google.android.material.progressindicator.LinearProgressIndicator
import com.google.android.material.tabs.TabLayout
import dev.unkernel.uniffi.ApprovalAction
import dev.unkernel.uniffi.ApprovalDelegate
import dev.unkernel.uniffi.ApprovalPrompt
import dev.unkernel.uniffi.AuditDelegate
import dev.unkernel.uniffi.DiffSummary
import dev.unkernel.uniffi.UnkernelRamSnapshot
import dev.unkernel.uniffi.UnkernelVm
import dev.unkernel.uniffi.defaultRestoreConfig
import dev.unkernel.uniffi.defaultVmOptions
import dev.unkernel.uniffi.doctorInfo
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.ArrayDeque
import java.util.Date
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicReference

class MainActivity : AppCompatActivity() {

    private enum class NetMode { AIRGAP, ALLOWLIST, FULL }

    companion object {
        private const val TAG = "UnkernelPocket"
        private const val MAX_AUDIT_LINES = 30
        private const val MAX_TERMINAL_CHARS = 24_000
    }

    private val vmExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "unkernel-vm-worker").apply { isDaemon = true }
    }

    @Volatile
    private var vm: UnkernelVm? = null

    @Volatile
    private var isPaused: Boolean = false

    @Volatile
    private var isDestroyedFlag: Boolean = false

    @Volatile
    private var activeNetMode: NetMode = NetMode.AIRGAP

    @Volatile
    private var activeFreezeOnAsk: Boolean = true

    private var runAsRoot: Boolean = false
    private val cmdHistory = mutableListOf<String>()
    private var historyCursor: Int = -1

    private val pendingLatch = AtomicReference<CountDownLatch?>(null)
    private val pendingDecision = AtomicReference(ApprovalAction.DENY_ONCE)

    private lateinit var homeDir: File
    private lateinit var cacheDirUk: File
    private lateinit var workDir: File

    // Header & nav
    private lateinit var vStatusDot: View
    private lateinit var tvHeaderSub: TextView
    private lateinit var tvNetBadge: TextView
    private lateinit var btnPause: MaterialButton
    private lateinit var btnReboot: MaterialButton
    private lateinit var progressBar: LinearProgressIndicator
    private lateinit var tabLayout: TabLayout

    // Tabs
    private lateinit var tabTerminal: View
    private lateinit var tabCow: View
    private lateinit var tabSecurity: View

    // Terminal tab
    private lateinit var terminalScroll: ScrollView
    private lateinit var tvTerminal: TextView
    private lateinit var tvUserMode: TextView
    private lateinit var etCommand: EditText
    private lateinit var btnHistory: MaterialButton
    private lateinit var btnRun: MaterialButton

    // :cow tab
    private lateinit var tvCowSummary: TextView
    private lateinit var tvHostFiles: TextView
    private lateinit var tvCowDiff: TextView
    private lateinit var btnStageCow: MaterialButton
    private lateinit var btnCommit: MaterialButton
    private lateinit var btnDiscard: MaterialButton

    // Security & Audit tab
    private lateinit var toggleNetMode: MaterialButtonToggleGroup
    private lateinit var etAllowHosts: EditText
    private lateinit var swAskFsWrite: MaterialSwitch
    private lateinit var swAskNet: MaterialSwitch
    private lateinit var swAskSensitive: MaterialSwitch
    private lateinit var btnApplyPolicy: MaterialButton
    private lateinit var tvTelemetry: TextView
    private lateinit var tvVmiHeader: TextView
    private lateinit var tvVmiList: TextView
    private lateinit var btnRefreshVmi: MaterialButton
    private lateinit var tvAuditHeader: TextView
    private lateinit var tvAuditLog: TextView
    private lateinit var btnClearAudit: MaterialButton

    private val terminalSpan = SpannableStringBuilder()
    private val auditRing = ArrayDeque<String>()
    private var totalAuditCount = 0

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        val rootLayout = findViewById<LinearLayout>(R.id.rootLayout)
        ViewCompat.setOnApplyWindowInsetsListener(rootLayout) { view, insets ->
            val sys = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.ime())
            view.setPadding(sys.left, sys.top, sys.right, sys.bottom)
            insets
        }

        bindViews()
        preparePrivateDirs()
        bindControls()
        bootVm()
    }

    private fun bindViews() {
        vStatusDot = findViewById(R.id.vStatusDot)
        tvHeaderSub = findViewById(R.id.tvHeaderSub)
        tvNetBadge = findViewById(R.id.tvNetBadge)
        btnPause = findViewById(R.id.btnPause)
        btnReboot = findViewById(R.id.btnReboot)
        progressBar = findViewById(R.id.progressBar)
        tabLayout = findViewById(R.id.tabLayout)

        tabTerminal = findViewById(R.id.tabTerminal)
        tabCow = findViewById(R.id.tabCow)
        tabSecurity = findViewById(R.id.tabSecurity)

        terminalScroll = findViewById(R.id.terminalScroll)
        tvTerminal = findViewById(R.id.tvTerminal)
        tvUserMode = findViewById(R.id.tvUserMode)
        etCommand = findViewById(R.id.etCommand)
        btnHistory = findViewById(R.id.btnHistory)
        btnRun = findViewById(R.id.btnRun)

        tvCowSummary = findViewById(R.id.tvCowSummary)
        tvHostFiles = findViewById(R.id.tvHostFiles)
        tvCowDiff = findViewById(R.id.tvCowDiff)
        btnStageCow = findViewById(R.id.btnStageCow)
        btnCommit = findViewById(R.id.btnCommit)
        btnDiscard = findViewById(R.id.btnDiscard)

        toggleNetMode = findViewById(R.id.toggleNetMode)
        etAllowHosts = findViewById(R.id.etAllowHosts)
        swAskFsWrite = findViewById(R.id.swAskFsWrite)
        swAskNet = findViewById(R.id.swAskNet)
        swAskSensitive = findViewById(R.id.swAskSensitive)
        btnApplyPolicy = findViewById(R.id.btnApplyPolicy)
        tvTelemetry = findViewById(R.id.tvTelemetry)
        tvVmiHeader = findViewById(R.id.tvVmiHeader)
        tvVmiList = findViewById(R.id.tvVmiList)
        btnRefreshVmi = findViewById(R.id.btnRefreshVmi)
        tvAuditHeader = findViewById(R.id.tvAuditHeader)
        tvAuditLog = findViewById(R.id.tvAuditLog)
        btnClearAudit = findViewById(R.id.btnClearAudit)
    }

    private fun preparePrivateDirs() {
        homeDir = File(filesDir, "uk-home").apply {
            mkdirs()
            setReadable(true, true)
            setWritable(true, true)
            setExecutable(true, true)
        }
        // Align cacheDir with $HOME/.cache/unkernel-rs so UnkernelRamSnapshot.load() finds it automatically.
        cacheDirUk = File(homeDir, ".cache/unkernel-rs").apply { mkdirs() }
        workDir = File(filesDir, "work").apply { mkdirs() }
        val notes = File(workDir, "notes.txt")
        if (!notes.exists()) {
            notes.writeText("Hello from Android app storage!\nThis file is mounted at /work:cow.\n")
        }
    }

    private fun bindControls() {
        tabLayout.addOnTabSelectedListener(object : TabLayout.OnTabSelectedListener {
            override fun onTabSelected(tab: TabLayout.Tab) {
                tabTerminal.visibility = if (tab.position == 0) View.VISIBLE else View.GONE
                tabCow.visibility = if (tab.position == 1) View.VISIBLE else View.GONE
                tabSecurity.visibility = if (tab.position == 2) View.VISIBLE else View.GONE
                if (tab.position == 1) refreshCowDiff(logToTerminal = false)
                if (tab.position == 2) refreshVmiProcesses(logToTerminal = false)
            }
            override fun onTabUnselected(tab: TabLayout.Tab) {}
            override fun onTabReselected(tab: TabLayout.Tab) {}
        })

        btnReboot.setOnClickListener { bootVm() }
        btnApplyPolicy.setOnClickListener {
            tabLayout.getTabAt(0)?.select()
            bootVm()
        }
        btnPause.setOnClickListener { togglePause() }

        toggleNetMode.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (isChecked) {
                etAllowHosts.visibility = if (checkedId == R.id.btnNetAllowlist) View.VISIBLE else View.GONE
            }
        }

        tvUserMode.setOnClickListener {
            runAsRoot = !runAsRoot
            tvUserMode.text = if (runAsRoot) "#" else "$"
            tvUserMode.setTextColor(
                getColor(if (runAsRoot) R.color.accent_amber else R.color.accent_emerald),
            )
            appendStyled(
                "==> Switched shell user to ${if (runAsRoot) "root (#)" else "user ($)"}\n",
                Color.parseColor("#38BDF8"),
            )
        }

        btnRun.setOnClickListener { submitCommandInput() }

        etCommand.setOnEditorActionListener { _, actionId, _ ->
            if (actionId == EditorInfo.IME_ACTION_SEND || actionId == EditorInfo.IME_ACTION_DONE) {
                submitCommandInput()
                true
            } else {
                false
            }
        }

        btnHistory.setOnClickListener {
            if (cmdHistory.isEmpty()) return@setOnClickListener
            historyCursor = if (historyCursor <= 0) cmdHistory.lastIndex else historyCursor - 1
            val prev = cmdHistory[historyCursor]
            etCommand.setText(prev)
            etCommand.setSelection(prev.length)
        }

        findViewById<Chip>(R.id.chipSysInfo).setOnClickListener {
            runShell("uname -a && id && grep PRETTY_NAME /etc/os-release && echo '--- /work/notes.txt ---' && cat /work/notes.txt")
        }

        findViewById<Chip>(R.id.chipCowEdit).setOnClickListener { stageCowDemoEdit() }
        btnStageCow.setOnClickListener { stageCowDemoEdit() }

        findViewById<Chip>(R.id.chipNetTest).setOnClickListener {
            runShell("wget -T 8 -qO- https://example.com | grep -o '<title>[^<]*</title>' || echo 'Blocked or denied (air-gap / policy worked)'")
        }

        findViewById<Chip>(R.id.chipFork).setOnClickListener { runForkDemo() }
        findViewById<Chip>(R.id.chipSnapshot).setOnClickListener { runSnapshotDemo() }
        findViewById<Chip>(R.id.chipProcs).setOnClickListener { refreshVmiProcesses(logToTerminal = true) }
        btnRefreshVmi.setOnClickListener { refreshVmiProcesses(logToTerminal = false) }

        findViewById<Chip>(R.id.chipApkCurl).setOnClickListener {
            if (activeNetMode == NetMode.AIRGAP) {
                appendStyled(
                    "ℹ VM is currently AIR-GAPPED. Open the Security tab → switch to Allowlist or Full Net → Apply & Reboot to run apk add.\n",
                    Color.parseColor("#F59E0B"),
                )
            } else {
                runShell("apk add --no-cache curl && curl --version | head -n 1", forceUser = "root")
            }
        }

        findViewById<Chip>(R.id.chipSelfTest).setOnClickListener { runSelfTestSuite() }

        findViewById<Chip>(R.id.chipClear).setOnClickListener {
            terminalSpan.clear()
            tvTerminal.text = ""
        }

        btnCommit.setOnClickListener { commitCowDiff() }
        btnDiscard.setOnClickListener { discardCowDiff() }
        btnClearAudit.setOnClickListener {
            synchronized(auditRing) {
                auditRing.clear()
                totalAuditCount = 0
            }
            tvAuditHeader.text = "HOST AUDIT STREAM (0 events)"
            tvAuditLog.text = "Audit log cleared."
            tabLayout.getTabAt(2)?.text = "Security"
        }
    }

    private fun submitCommandInput() {
        val cmd = etCommand.text?.toString()?.trim().orEmpty()
        if (cmd.isEmpty()) return
        if (cmdHistory.lastOrNull() != cmd) cmdHistory.add(cmd)
        historyCursor = cmdHistory.size
        etCommand.text?.clear()
        runShell(cmd)
    }

    private fun stageCowDemoEdit() {
        val ts = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
        runShell(
            "echo 'staged edit from guest at $ts' >> /work/notes.txt && " +
                "echo 'draft created at $ts' > /work/agent_draft.txt && " +
                "ls -la /work",
            refreshDiffAfter = true,
        )
    }

    private fun selectedNetMode(): NetMode = when (toggleNetMode.checkedButtonId) {
        R.id.btnNetAllowlist -> NetMode.ALLOWLIST
        R.id.btnNetFull -> NetMode.FULL
        else -> NetMode.AIRGAP
    }

    private fun setBusy(busy: Boolean) {
        runOnUiThread {
            progressBar.visibility = if (busy) View.VISIBLE else View.INVISIBLE
            btnRun.isEnabled = !busy && vm != null
            btnPause.isEnabled = !busy && vm != null
            btnStageCow.isEnabled = !busy && vm != null
            btnCommit.isEnabled = !busy && vm != null
            btnDiscard.isEnabled = !busy && vm != null
            btnReboot.isEnabled = !busy
            btnApplyPolicy.isEnabled = !busy
        }
    }

    private fun updateHeaderState(mode: NetMode, paused: Boolean) {
        runOnUiThread {
            when (mode) {
                NetMode.AIRGAP -> {
                    tvNetBadge.text = "AIR-GAPPED"
                    tvNetBadge.setBackgroundResource(R.drawable.bg_pill_ok)
                    tvNetBadge.setTextColor(getColor(R.color.accent_emerald))
                }
                NetMode.ALLOWLIST -> {
                    tvNetBadge.text = "ALLOWLIST"
                    tvNetBadge.setBackgroundResource(R.drawable.bg_pill_warn)
                    tvNetBadge.setTextColor(getColor(R.color.accent_amber))
                }
                NetMode.FULL -> {
                    tvNetBadge.text = "ONLINE"
                    tvNetBadge.setBackgroundResource(R.drawable.bg_pill_info)
                    tvNetBadge.setTextColor(getColor(R.color.accent_cyan))
                }
            }
            val dotColor = when {
                vm == null -> getColor(R.color.accent_cyan)
                paused -> getColor(R.color.accent_amber)
                else -> getColor(R.color.accent_emerald)
            }
            vStatusDot.backgroundTintList = ColorStateList.valueOf(dotColor)
            btnPause.text = if (paused) "▶" else "⏸"
        }
    }

    private fun bootVm() {
        val mode = selectedNetMode()
        val allowHosts = if (mode == NetMode.ALLOWLIST) {
            etAllowHosts.text?.toString()
                ?.split(',', ' ')
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() }
                .orEmpty()
                .ifEmpty { listOf("example.com", "dl-cdn.alpinelinux.org") }
        } else {
            emptyList()
        }
        val askFsWrite = swAskFsWrite.isChecked
        val askNet = swAskNet.isChecked && mode != NetMode.AIRGAP
        val askSensitive = swAskSensitive.isChecked
        val freezeAny = askFsWrite || askNet || askSensitive

        activeNetMode = mode
        activeFreezeOnAsk = freezeAny
        updateHeaderState(mode, paused = false)
        setBusy(true)

        val netDesc = when (mode) {
            NetMode.AIRGAP -> "air-gapped"
            NetMode.ALLOWLIST -> "allowlist=[${allowHosts.joinToString(",")}]"
            NetMode.FULL -> "full-net"
        }
        appendStyled(
            "==> Booting Linux 7.x micro-VM ($netDesc, freeze_on_ask=$freezeAny)...\n",
            Color.parseColor("#38BDF8"),
        )

        vmExecutor.execute {
            try {
                vm?.let { old ->
                    runCatching { old.shutdown() }
                    runCatching { old.close() }
                }
                vm = null
                isPaused = false

                val doc = doctorInfo(cacheDirUk.absolutePath)
                val selinux = runCatching {
                    File("/proc/self/attr/current").readText().trim('\u0000', '\n', ' ')
                }.getOrDefault("restricted")

                if (!doc.readyOffline) {
                    appendStyled(
                        "    First launch: downloading Alpine + unkernel.wasm (~20 MB) & AOT compiling .cwasm...\n",
                        Color.parseColor("#94A3B8"),
                    )
                }

                val opts = defaultVmOptions().copy(
                    homeDir = homeDir.absolutePath,
                    cacheDir = cacheDirUk.absolutePath,
                    mounts = listOf("${workDir.absolutePath}:/work:cow"),
                    offline = doc.readyOffline,
                    net = mode != NetMode.AIRGAP,
                    allowHosts = allowHosts,
                    askNet = askNet,
                    askFsWrite = askFsWrite,
                    askSensitiveRead = askSensitive,
                    freezeOnAsk = freezeAny,
                )

                val approvalDelegate = if (freezeAny) {
                    object : ApprovalDelegate {
                        override fun onApproval(prompt: ApprovalPrompt): ApprovalAction {
                            return promptUserOnMainThread(prompt)
                        }
                    }
                } else {
                    null
                }

                val auditDelegate = object : AuditDelegate {
                    override fun onAuditJson(eventJson: String) {
                        recordAuditEvent(eventJson)
                    }
                }

                val t0 = SystemClock.elapsedRealtime()
                val booted = UnkernelVm.boot(opts, approvalDelegate, auditDelegate)
                val wallMs = SystemClock.elapsedRealtime() - t0
                val stats = booted.bootStats()
                vm = booted

                val warm = stats.fromCwasmCache || stats.moduleLoadMs < 500uL
                val modeTag = if (warm) "WARM (.cwasm)" else "COLD (AOT)"
                val abi = Build.SUPPORTED_ABIS.firstOrNull() ?: doc.arch
                val rssStr = String.format(Locale.US, "%.1f", stats.peakRssMib)
                val headerSummary = "$abi · ${if (warm) "WARM" else "COLD"} ${wallMs}ms · ${rssStr} MiB"
                val telemetry = buildString {
                    append("Runtime:  unkernel-rs v${doc.version} (kernel ${doc.unkernelVersion})\n")
                    append("Device:   ${Build.MODEL} · Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}) · $abi\n")
                    append("Boot:     $modeTag in ${wallMs} ms (load ${stats.moduleLoadMs} ms, ready ${stats.readyMs} ms)\n")
                    append("Memory:   Peak RSS $rssStr MiB (guest 128 MiB, ${stats.cpus} vCPU)\n")
                    append("SELinux:  $selinux\n")
                    append("Cache:    ${doc.cacheDir}")
                }

                runOnUiThread {
                    tvHeaderSub.text = headerSummary
                    tvTelemetry.text = telemetry
                }
                updateHeaderState(mode, paused = false)
                appendStyled(
                    "✔ VM ready ($modeTag: ${wallMs} ms · RSS $rssStr MiB)\n",
                    Color.parseColor("#34D399"),
                )
                Log.i(TAG, "BOOT_OK mode=$modeTag net=$mode wall_ms=$wallMs ready_ms=${stats.readyMs} rss=$rssStr selinux=$selinux")
                refreshCowDiffInternal(booted, logToTerminal = false)
                refreshVmiInternal(booted, logToTerminal = false)
            } catch (t: Throwable) {
                Log.e(TAG, "Boot failed", t)
                appendStyled("✖ Boot failed: ${t.message}\n", Color.parseColor("#FB7185"))
                runOnUiThread {
                    tvHeaderSub.text = "Boot failed"
                    tvTelemetry.text = "Boot failed: ${t.message}"
                }
            } finally {
                setBusy(false)
            }
        }
    }

    private fun promptUserOnMainThread(prompt: ApprovalPrompt): ApprovalAction {
        if (isDestroyedFlag || isFinishing) return ApprovalAction.DENY_ONCE

        val latch = CountDownLatch(1)
        pendingDecision.set(ApprovalAction.DENY_ONCE)
        pendingLatch.set(latch)

        val procLine = prompt.procInfo?.let { "${it.comm} (pid ${it.pid}, ppid ${it.ppid})" } ?: "guest kernel"
        val detailLine = prompt.detail?.takeIf { it.isNotBlank() }?.let { "\nDetail:  $it" } ?: ""
        val message = buildString {
            append("The guest Linux kernel & monotonic clock are FROZEN mid-syscall.\n\n")
            append("Action:  ${prompt.kind}\n")
            append("Target:  ${prompt.target}\n")
            append("Process: $procLine")
            append(detailLine)
        }

        appendStyled(
            "❄ FREEZE-ON-ASK [${prompt.kind}] target=${prompt.target} proc=$procLine\n",
            Color.parseColor("#FBBF24"),
        )
        Log.i(TAG, "FREEZE_ON_ASK kind=${prompt.kind} target=${prompt.target} proc=$procLine")

        runOnUiThread {
            if (isDestroyedFlag || isFinishing) {
                latch.countDown()
                return@runOnUiThread
            }
            vStatusDot.backgroundTintList = ColorStateList.valueOf(getColor(R.color.accent_amber))
            MaterialAlertDialogBuilder(this)
                .setTitle("❄ Guest Kernel Frozen")
                .setMessage(message)
                .setCancelable(false)
                .setNegativeButton("Deny") { _, _ ->
                    pendingDecision.set(ApprovalAction.DENY_ONCE)
                    latch.countDown()
                }
                .setNeutralButton("Allow Always") { _, _ ->
                    pendingDecision.set(ApprovalAction.ALLOW_ALWAYS)
                    latch.countDown()
                }
                .setPositiveButton("Allow Once") { _, _ ->
                    pendingDecision.set(ApprovalAction.ALLOW_ONCE)
                    latch.countDown()
                }
                .show()
        }

        try {
            latch.await()
        } catch (_: InterruptedException) {
            return ApprovalAction.DENY_ONCE
        } finally {
            pendingLatch.compareAndSet(latch, null)
            updateHeaderState(activeNetMode, isPaused)
        }
        val decision = pendingDecision.get()
        val decColor = if (decision == ApprovalAction.ALLOW_ONCE || decision == ApprovalAction.ALLOW_ALWAYS) {
            Color.parseColor("#34D399")
        } else {
            Color.parseColor("#FB7185")
        }
        appendStyled("  → Decision: $decision\n", decColor)
        return decision
    }

    private fun runShell(
        script: String,
        refreshDiffAfter: Boolean = false,
        forceUser: String? = null,
    ) {
        val current = vm ?: return
        val effectiveUser = forceUser ?: if (runAsRoot) "root" else null
        val promptChar = if (effectiveUser == "root") "#" else "$"
        val timeoutMs: ULong? = if (activeFreezeOnAsk) null else 30_000uL

        setBusy(true)
        appendStyled("\n$promptChar $script\n", Color.parseColor("#34D399"), bold = true)

        vmExecutor.execute {
            try {
                val t0 = SystemClock.elapsedRealtime()
                val res = current.shell(script, effectiveUser, timeoutMs)
                val dt = SystemClock.elapsedRealtime() - t0
                if (res.stdoutText.isNotEmpty()) {
                    appendStyled(res.stdoutText.trimEnd('\n') + "\n", Color.parseColor("#F1F5F9"))
                }
                if (res.stderrText.isNotEmpty()) {
                    appendStyled("[stderr] ${res.stderrText.trimEnd('\n')}\n", Color.parseColor("#FB7185"))
                }
                val exitCode = res.exitCode ?: -1
                appendStyled(
                    "[exit=$exitCode · ${dt} ms]\n",
                    if (exitCode == 0) Color.parseColor("#64748B") else Color.parseColor("#F59E0B"),
                )
                Log.i(TAG, "EXEC_OK user=${effectiveUser ?: "user"} exit=$exitCode ms=$dt")
                if (refreshDiffAfter || script.contains("/work")) {
                    refreshCowDiffInternal(current, logToTerminal = false)
                }
            } catch (t: Throwable) {
                Log.e(TAG, "Exec error", t)
                appendStyled("✖ Error: ${t.message}\n", Color.parseColor("#FB7185"))
            } finally {
                setBusy(false)
            }
        }
    }

    private fun runSelfTestSuite() {
        val current = vm ?: return
        setBusy(true)
        appendStyled("\n==> Running Automated Self-Test Suite (${Build.SUPPORTED_ABIS.firstOrNull() ?: "unknown"})...\n", Color.parseColor("#38BDF8"), bold = true)

        vmExecutor.execute {
            val results = mutableListOf<String>()
            try {
                // 1. Exec & kernel check
                val tExec = SystemClock.elapsedRealtime()
                val r = current.shell("uname -srm && id -un", null, 15_000uL)
                val execMs = SystemClock.elapsedRealtime() - tExec
                check(r.exitCode == 0) { "exec exit=${r.exitCode}" }
                results += "✔ [1/5] Exec (${execMs} ms): ${r.stdoutText.trim().replace("\n", " · ")}"

                // 2. Live VM Fork isolation
                current.shell("echo selftest-ok > /tmp/st.txt && rm -f /tmp/st_child.txt", null, 15_000uL)
                val tFork = SystemClock.elapsedRealtime()
                val child = current.fork(defaultRestoreConfig().copy(mounts = emptyList(), offline = true))
                val forkMs = SystemClock.elapsedRealtime() - tFork
                try {
                    val cOut = child.shell("echo child > /tmp/st_child.txt && cat /tmp/st.txt", null, 15_000uL)
                    check(cOut.stdoutText.trim() == "selftest-ok") { "fork read mismatch" }
                } finally {
                    child.shutdown()
                    child.close()
                }
                val pCheck = current.shell("test ! -e /tmp/st_child.txt && echo OK", null, 15_000uL)
                check(pCheck.stdoutText.trim() == "OK") { "fork leaked into parent" }
                results += "✔ [2/5] Live Fork (${forkMs} ms): isolated branch verified"

                // 3. Portable KWSNAP1 save + load + restore
                val tSnap = SystemClock.elapsedRealtime()
                val snap = current.ramSnapshot()
                val f = File(filesDir, "selftest.kwsnap")
                snap.saveKwsnap(f.absolutePath)
                val saveMs = SystemClock.elapsedRealtime() - tSnap
                val mib = String.format(Locale.US, "%.1f", f.length() / (1024.0 * 1024.0))
                snap.close()

                val tRes = SystemClock.elapsedRealtime()
                val loaded = UnkernelRamSnapshot.load(f.absolutePath)
                val restored = loaded.restore(defaultRestoreConfig().copy(mounts = emptyList(), offline = true))
                val restoreMs = SystemClock.elapsedRealtime() - tRes
                try {
                    val rOut = restored.shell("cat /tmp/st.txt", null, 15_000uL)
                    check(rOut.stdoutText.trim() == "selftest-ok") { "kwsnap state mismatch" }
                } finally {
                    restored.shutdown()
                    restored.close()
                    loaded.close()
                    f.delete()
                }
                results += "✔ [3/5] KWSNAP1 ($mib MiB): save ${saveMs} ms · restore ${restoreMs} ms"

                // 4. SharedMemory VMI processes
                val procs = current.activeProcesses()
                check(procs.isNotEmpty()) { "no VMI processes" }
                results += "✔ [4/5] SharedMemory VMI: ${procs.size} active guest tasks"

                // 5. Kernel Pause & Resume
                val pausedOk = current.pause()
                Thread.sleep(60)
                val frozenMs = current.resume() ?: 0uL
                results += "✔ [5/5] Kernel Freeze/Resume: changed=$pausedOk · frozen ${frozenMs} ms"

                val report = results.joinToString("\n") + "\n✔ ALL 5/5 SELF-TESTS PASSED!\n"
                appendStyled(report, Color.parseColor("#34D399"))
                Log.i(TAG, "SELFTEST_PASS exec_ms=$execMs fork_ms=$forkMs save_ms=$saveMs restore_ms=$restoreMs vmi=${procs.size} frozen_ms=$frozenMs")
                refreshVmiInternal(current, logToTerminal = false)
            } catch (t: Throwable) {
                Log.e(TAG, "SELFTEST_FAIL", t)
                val partial = if (results.isNotEmpty()) results.joinToString("\n") + "\n" else ""
                appendStyled("${partial}✖ SELF-TEST FAILED: ${t.message}\n", Color.parseColor("#FB7185"))
            } finally {
                setBusy(false)
            }
        }
    }

    private fun runForkDemo() {
        val current = vm ?: return
        setBusy(true)
        appendStyled("\n==> Live VM Fork Demo (~40 ms RAM clone)...\n", Color.parseColor("#38BDF8"))

        vmExecutor.execute {
            try {
                current.shell("echo 'parent-state-42' > /tmp/parent.txt && rm -f /tmp/fork_only.txt", null, 15_000uL)
                val t0 = SystemClock.elapsedRealtime()
                val child = current.fork(defaultRestoreConfig().copy(mounts = emptyList(), offline = true))
                val forkMs = SystemClock.elapsedRealtime() - t0
                try {
                    val childOut = child.shell(
                        "echo 'mutated-in-child' > /tmp/fork_only.txt && echo \"parent.txt=$(cat /tmp/parent.txt), fork_only=$(cat /tmp/fork_only.txt)\"",
                        null,
                        15_000uL,
                    )
                    val parentCheck = current.shell(
                        "test ! -e /tmp/fork_only.txt && echo 'PARENT_ISOLATED=true' || echo 'LEAK'",
                        null,
                        15_000uL,
                    )
                    appendStyled("✔ Forked live VM in ${forkMs} ms!\n", Color.parseColor("#34D399"))
                    appendStyled(
                        "  Child:  ${childOut.stdoutText.trim()}\n  Parent: ${parentCheck.stdoutText.trim()}\n",
                        Color.parseColor("#F1F5F9"),
                    )
                    Log.i(TAG, "FORK_OK fork_ms=$forkMs parent=${parentCheck.stdoutText.trim()}")
                } finally {
                    child.shutdown()
                    child.close()
                }
            } catch (t: Throwable) {
                Log.e(TAG, "Fork failed", t)
                appendStyled("✖ Fork failed: ${t.message}\n", Color.parseColor("#FB7185"))
            } finally {
                setBusy(false)
            }
        }
    }

    private fun runSnapshotDemo() {
        val current = vm ?: return
        setBusy(true)
        appendStyled("\n==> Portable KWSNAP1 Checkpoint Save & Restore...\n", Color.parseColor("#A78BFA"))

        vmExecutor.execute {
            try {
                current.shell("echo 'survives-kwsnap1' > /tmp/checkpoint.txt", null, 15_000uL)
                val t0 = SystemClock.elapsedRealtime()
                val snap = current.ramSnapshot()
                val snapFile = File(filesDir, "warm.kwsnap")
                snap.saveKwsnap(snapFile.absolutePath)
                val saveMs = SystemClock.elapsedRealtime() - t0
                val sizeMib = String.format(Locale.US, "%.2f", snapFile.length() / (1024.0 * 1024.0))
                snap.close()

                val t1 = SystemClock.elapsedRealtime()
                val loaded = UnkernelRamSnapshot.load(snapFile.absolutePath)
                val restored = loaded.restore(defaultRestoreConfig().copy(mounts = emptyList(), offline = true))
                val restoreMs = SystemClock.elapsedRealtime() - t1
                try {
                    val out = restored.shell("cat /tmp/checkpoint.txt && uname -r", null, 15_000uL)
                    appendStyled(
                        "✔ Saved KWSNAP1 ($sizeMib MiB) in ${saveMs} ms · Restored VM in ${restoreMs} ms\n",
                        Color.parseColor("#34D399"),
                    )
                    appendStyled(
                        "  Guest verified: ${out.stdoutText.trim().replace("\n", " · ")}\n",
                        Color.parseColor("#F1F5F9"),
                    )
                    Log.i(TAG, "KWSNAP_OK mib=$sizeMib save_ms=$saveMs restore_ms=$restoreMs")
                } finally {
                    restored.shutdown()
                    restored.close()
                    loaded.close()
                }
            } catch (t: Throwable) {
                Log.e(TAG, "Snapshot failed", t)
                appendStyled("✖ Snapshot failed: ${t.message}\n", Color.parseColor("#FB7185"))
            } finally {
                setBusy(false)
            }
        }
    }

    private fun refreshVmiProcesses(logToTerminal: Boolean) {
        val current = vm ?: return
        if (logToTerminal) setBusy(true)
        vmExecutor.execute {
            try {
                refreshVmiInternal(current, logToTerminal)
            } catch (t: Throwable) {
                if (logToTerminal) appendStyled("✖ VMI error: ${t.message}\n", Color.parseColor("#FB7185"))
            } finally {
                if (logToTerminal) setBusy(false)
            }
        }
    }

    private fun refreshVmiInternal(current: UnkernelVm, logToTerminal: Boolean) {
        val procs = current.activeProcesses()
        val lines = procs.joinToString("\n") { p ->
            String.format(Locale.US, "pid=%-4d ppid=%-4d %s", p.pid.toInt(), p.ppid.toInt(), p.comm)
        }
        runOnUiThread {
            tvVmiHeader.text = "SHAREDMEMORY VMI PROCESSES (${procs.size} active)"
            tvVmiList.text = lines.ifBlank { "(none)" }
        }
        if (logToTerminal) {
            appendStyled("\n==> SharedMemory VMI task_struct (${procs.size} active):\n", Color.parseColor("#A78BFA"))
            appendStyled("$lines\n", Color.parseColor("#CBD5E1"))
        }
        Log.i(TAG, "VMI_PROCS count=${procs.size}")
    }

    private fun togglePause() {
        val current = vm ?: return
        vmExecutor.execute {
            try {
                if (!isPaused) {
                    val changed = current.pause()
                    isPaused = true
                    updateHeaderState(activeNetMode, paused = true)
                    appendStyled("⏸ Guest Linux kernel PAUSED (changed=$changed)\n", Color.parseColor("#FBBF24"))
                    Log.i(TAG, "PAUSE_OK changed=$changed")
                } else {
                    val pausedMs = current.resume()
                    isPaused = false
                    updateHeaderState(activeNetMode, paused = false)
                    appendStyled(
                        "▶ Guest Linux kernel RESUMED (frozen for ${pausedMs ?: 0u} ms)\n",
                        Color.parseColor("#34D399"),
                    )
                    Log.i(TAG, "RESUME_OK paused_ms=${pausedMs ?: 0u}")
                }
            } catch (t: Throwable) {
                appendStyled("✖ Pause/Resume error: ${t.message}\n", Color.parseColor("#FB7185"))
            }
        }
    }

    private fun refreshCowDiff(logToTerminal: Boolean) {
        val current = vm ?: return
        vmExecutor.execute {
            try {
                refreshCowDiffInternal(current, logToTerminal)
            } catch (t: Throwable) {
                if (logToTerminal) appendStyled("✖ Diff error: ${t.message}\n", Color.parseColor("#FB7185"))
            }
        }
    }

    private fun refreshCowDiffInternal(current: UnkernelVm, logToTerminal: Boolean) {
        val diff = current.workspaceDiff("/work")
        val hostFiles = workDir.listFiles()?.map { it.name }?.sorted().orEmpty()
        renderDiffUi(diff, hostFiles)
        if (logToTerminal) {
            appendStyled(
                "\n==> :cow Diff (+${diff.created.size} ~${diff.modified.size} -${diff.deleted.size})\n",
                Color.parseColor("#34D399"),
            )
            appendStyled(diff.unifiedDiff.ifBlank { "(no staged changes)" } + "\n", Color.parseColor("#CBD5E1"))
        }
    }

    private fun commitCowDiff() {
        val current = vm ?: return
        setBusy(true)
        vmExecutor.execute {
            try {
                val summary = current.commitWorkspace("/work")
                appendStyled(
                    "✔ Committed :cow draft to Android storage (+${summary.created.size} ~${summary.modified.size} -${summary.deleted.size})\n",
                    Color.parseColor("#34D399"),
                )
                Log.i(TAG, "COW_COMMIT_OK created=${summary.created.size} modified=${summary.modified.size}")
                refreshCowDiffInternal(current, logToTerminal = false)
            } catch (t: Throwable) {
                appendStyled("✖ Commit failed: ${t.message}\n", Color.parseColor("#FB7185"))
            } finally {
                setBusy(false)
            }
        }
    }

    private fun discardCowDiff() {
        val current = vm ?: return
        setBusy(true)
        vmExecutor.execute {
            try {
                current.discardWorkspace("/work")
                appendStyled("↩ Discarded all staged :cow edits (Android host untouched)\n", Color.parseColor("#FBBF24"))
                Log.i(TAG, "COW_DISCARD_OK")
                refreshCowDiffInternal(current, logToTerminal = false)
            } catch (t: Throwable) {
                appendStyled("✖ Discard failed: ${t.message}\n", Color.parseColor("#FB7185"))
            } finally {
                setBusy(false)
            }
        }
    }

    private fun renderDiffUi(diff: DiffSummary, hostFiles: List<String>) {
        val total = diff.created.size + diff.modified.size + diff.deleted.size
        val summaryText = if (total == 0) {
            "Clean overlay — no staged modifications."
        } else {
            "Staged: +${diff.created.size} created · ~${diff.modified.size} modified · -${diff.deleted.size} deleted"
        }
        val hostText = "Android app storage (${hostFiles.size} file${if (hostFiles.size == 1) "" else "s"}): ${hostFiles.joinToString(", ")}"
        val styledDiff = colorizeUnifiedDiff(diff.unifiedDiff)
        runOnUiThread {
            tabLayout.getTabAt(1)?.text = if (total > 0) ":cow ($total)" else ":cow Diff"
            tvCowSummary.text = summaryText
            tvHostFiles.text = hostText
            tvCowDiff.text = styledDiff
        }
    }

    private fun colorizeUnifiedDiff(raw: String): CharSequence {
        if (raw.isBlank()) return "(clean overlay — tap 'Stage Edit' below or write to /work in Terminal)"
        val ssb = SpannableStringBuilder()
        for (line in raw.lines()) {
            val start = ssb.length
            ssb.append(line).append('\n')
            val end = ssb.length
            when {
                line.startsWith("+") && !line.startsWith("+++") -> {
                    ssb.setSpan(ForegroundColorSpan(Color.parseColor("#34D399")), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    ssb.setSpan(BackgroundColorSpan(Color.parseColor("#0D281D")), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                }
                line.startsWith("-") && !line.startsWith("---") -> {
                    ssb.setSpan(ForegroundColorSpan(Color.parseColor("#FB7185")), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    ssb.setSpan(BackgroundColorSpan(Color.parseColor("#2B1219")), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                }
                line.startsWith("@@") -> {
                    ssb.setSpan(ForegroundColorSpan(Color.parseColor("#38BDF8")), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                }
                line.startsWith("---") || line.startsWith("+++") -> {
                    ssb.setSpan(ForegroundColorSpan(Color.parseColor("#F1F5F9")), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    ssb.setSpan(StyleSpan(Typeface.BOLD), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                }
                else -> {
                    ssb.setSpan(ForegroundColorSpan(Color.parseColor("#94A3B8")), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                }
            }
        }
        return ssb
    }

    private fun recordAuditEvent(eventJson: String) {
        val formatted = runCatching {
            val obj = JSONObject(eventJson)
            val kind = obj.optString("event", obj.optString("kind", "event"))
            val summary = obj.optString("target", obj.optString("path", obj.optString("comm", "")))
            val ts = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
            if (summary.isNotEmpty()) "$ts · $kind · $summary" else "$ts · $kind"
        }.getOrElse { eventJson.take(90) }

        synchronized(auditRing) {
            totalAuditCount++
            auditRing.addFirst(formatted)
            while (auditRing.size > MAX_AUDIT_LINES) auditRing.removeLast()
            val count = totalAuditCount
            val body = auditRing.joinToString("\n")
            runOnUiThread {
                tabLayout.getTabAt(2)?.text = "Security ($count)"
                tvAuditHeader.text = "HOST AUDIT STREAM ($count events)"
                tvAuditLog.text = body
            }
        }
    }

    private fun appendStyled(text: String, color: Int, bold: Boolean = false) {
        runOnUiThread {
            val start = terminalSpan.length
            terminalSpan.append(text)
            val end = terminalSpan.length
            terminalSpan.setSpan(ForegroundColorSpan(color), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            if (bold) {
                terminalSpan.setSpan(StyleSpan(Typeface.BOLD), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            }
            if (terminalSpan.length > MAX_TERMINAL_CHARS) {
                terminalSpan.delete(0, terminalSpan.length - MAX_TERMINAL_CHARS)
            }
            tvTerminal.text = terminalSpan
            terminalScroll.post { terminalScroll.fullScroll(View.FOCUS_DOWN) }
        }
    }

    override fun onDestroy() {
        isDestroyedFlag = true
        pendingDecision.set(ApprovalAction.DENY_ONCE)
        pendingLatch.getAndSet(null)?.countDown()
        val old = vm
        vm = null
        vmExecutor.execute {
            runCatching { old?.shutdown() }
            runCatching { old?.close() }
        }
        vmExecutor.shutdown()
        super.onDestroy()
    }
}
