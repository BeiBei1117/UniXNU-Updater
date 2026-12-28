import Foundation
import AppKit

// ------------------------------------------------------------------ GUI helpers
final class FlippedView: NSView { override var isFlipped: Bool { true } }

func label(_ text: String, size: CGFloat = 13, weight: NSFont.Weight = .regular, color: NSColor = .labelColor) -> NSTextField {
    let l = NSTextField(labelWithString: text)
    l.font = NSFont.systemFont(ofSize: size, weight: weight)
    l.textColor = color
    l.lineBreakMode = .byTruncatingTail
    return l
}

func button(_ title: String, _ target: AnyObject, _ action: Selector) -> NSButton {
    let b = NSButton(title: title, target: target, action: action)
    b.bezelStyle = .rounded
    b.controlSize = .large
    return b
}

func scrollTextView(editable: Bool, mono: Bool, size: CGFloat = 12) -> (NSScrollView, NSTextView) {
    let sv = NSScrollView()
    sv.hasVerticalScroller = true
    sv.borderType = .bezelBorder
    sv.autohidesScrollers = true
    let tv = NSTextView(frame: NSRect(x: 0, y: 0, width: 100, height: 100))
    tv.isEditable = editable
    tv.isSelectable = true
    tv.isRichText = false
    tv.font = mono ? NSFont.monospacedSystemFont(ofSize: size, weight: .regular) : NSFont.systemFont(ofSize: size)
    tv.textColor = .labelColor
    tv.backgroundColor = .textBackgroundColor
    tv.autoresizingMask = [.width]
    tv.isVerticallyResizable = true
    tv.isHorizontallyResizable = false
    tv.textContainer?.widthTracksTextView = true
    tv.textContainerInset = NSSize(width: 4, height: 4)
    sv.documentView = tv
    return (sv, tv)
}

func fmtMB(_ b: Int64) -> String { String(format: "%.1f MB", Double(b) / 1048576) }

func localTime(_ iso: String?) -> String {
    guard let s = iso, !s.isEmpty else { return "" }
    let f = ISO8601DateFormatter()
    f.formatOptions = [.withInternetDateTime]
    var dt = f.date(from: s)
    if dt == nil { f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]; dt = f.date(from: s) }
    guard let d = dt else { return s }
    let o = DateFormatter(); o.dateFormat = "yyyy-MM-dd HH:mm"
    o.timeZone = TimeZone.current
    let tz = TimeZone.current.abbreviation(for: d) ?? "local"
    return o.string(from: d) + " (\(tz))"
}

func displayVersion(_ v: String?) -> String { (v == nil || v == "factory") ? "出厂版本" : v! }

final class GUIProgress: ProgressReporter {
    weak var vc: MainViewController?
    init(_ vc: MainViewController) { self.vc = vc }
    func phase(_ p: ProgressPhase, _ text: String) {
        DispatchQueue.main.async { self.vc?.setPhase(p, text) }
    }
    func download(received: Int64, total: Int64, speed: Double) {
        DispatchQueue.main.async { self.vc?.setDownload(received, total, speed) }
    }
}

// ------------------------------------------------------------------ main view controller
final class MainViewController: NSViewController {
    private let otaQueue = DispatchQueue(label: "org.unixnu.ota.gui.worker")
    var configOverride: String? = nil

    let iconView = NSImageView()
    let titleLabel = label("UniXNU 系统更新", size: 22, weight: .bold)
    let espLabel = label("正在检测 ESP 分区…", size: 12, color: .secondaryLabelColor)
    let refreshBtn = NSButton()

    let curVerTitle = label("当前版本", size: 11, color: .secondaryLabelColor)
    let curVerLabel = label("—", size: 22, weight: .semibold)
    let latestVerTitle = label("最新版本", size: 11, color: .secondaryLabelColor)
    let latestVerLabel = label("—", size: 22, weight: .semibold)
    let pubLabel = label("发布时间：—", size: 11, color: .secondaryLabelColor)
    let compatLabel = label("", size: 12, weight: .semibold)
    let arrowLabel = label("→", size: 22, color: .tertiaryLabelColor)

    let notesTitle = label("更新说明", size: 12, weight: .semibold)
    var notesScroll: NSScrollView!
    var notesView: NSTextView!

    let progress = NSProgressIndicator()
    let statusLabel = label("就绪", size: 12)

    var checkBtn: NSButton!
    var updateBtn: NSButton!
    var rollbackBtn: NSButton!
    var diagBtn: NSButton!
    var settingsBtn: NSButton!
    let autoSwitch = NSSwitch()
    let autoLabel = label("后台自动检查更新（开机及每 6 小时）", size: 12)

    var logScroll: NSScrollView!
    var logView: NSTextView!

    var busy = false
    var isWriting = false
    var lastCheck: CheckResult? = nil
    var rebootPending = false
    var espRoot: String? = nil
    var espHasBackup = false
    var lastDiscoverErr: String? = nil
    var settingsController: SettingsViewController? = nil

    override func loadView() {
        let root = FlippedView(frame: NSRect(x: 0, y: 0, width: 700, height: 600))
        root.autoresizingMask = [.width, .height]
        view = root
        buildUI()
    }

    func buildUI() {
        let W = view.bounds.width
        // header
        iconView.image = NSApp.applicationIconImage
        iconView.imageScaling = .scaleProportionallyUpOrDown
        iconView.frame = NSRect(x: 20, y: 16, width: 52, height: 52)
        view.addSubview(iconView)
        titleLabel.frame = NSRect(x: 84, y: 16, width: 400, height: 28)
        view.addSubview(titleLabel)
        espLabel.frame = NSRect(x: 84, y: 46, width: W - 140, height: 18)
        espLabel.autoresizingMask = [.width]
        view.addSubview(espLabel)
        refreshBtn.image = NSImage(systemSymbolName: "arrow.clockwise", accessibilityDescription: "刷新")
        refreshBtn.bezelStyle = .texturedRounded
        refreshBtn.isBordered = false
        refreshBtn.target = self
        refreshBtn.action = #selector(refreshESP)
        refreshBtn.toolTip = "重新检测 ESP 分区"
        refreshBtn.frame = NSRect(x: W - 44, y: 26, width: 26, height: 26)
        refreshBtn.autoresizingMask = [.minXMargin]
        view.addSubview(refreshBtn)

        // version card
        let card = NSBox(frame: NSRect(x: 20, y: 80, width: W - 40, height: 92))
        card.boxType = .custom
        card.titlePosition = .noTitle
        card.cornerRadius = 10
        card.borderWidth = 1
        card.borderColor = .separatorColor
        card.fillColor = .controlBackgroundColor
        card.autoresizingMask = [.width]
        view.addSubview(card)
        let cv = FlippedView(frame: card.contentView!.bounds)
        cv.autoresizingMask = [.width, .height]
        card.contentView!.addSubview(cv)
        curVerTitle.frame = NSRect(x: 18, y: 12, width: 270, height: 16); cv.addSubview(curVerTitle)
        curVerLabel.frame = NSRect(x: 18, y: 30, width: 220, height: 30); cv.addSubview(curVerLabel)
        arrowLabel.frame = NSRect(x: 250, y: 32, width: 30, height: 30); cv.addSubview(arrowLabel)
        latestVerTitle.frame = NSRect(x: 300, y: 12, width: 340, height: 16)
        latestVerTitle.autoresizingMask = [.width]; cv.addSubview(latestVerTitle)
        latestVerLabel.frame = NSRect(x: 300, y: 30, width: 180, height: 30); cv.addSubview(latestVerLabel)
        pubLabel.frame = NSRect(x: 18, y: 64, width: 320, height: 16); cv.addSubview(pubLabel)
        compatLabel.frame = NSRect(x: 340, y: 62, width: 300, height: 18)
        compatLabel.autoresizingMask = [.minXMargin]
        compatLabel.alignment = .right
        cv.addSubview(compatLabel)

        // notes
        notesTitle.frame = NSRect(x: 22, y: 180, width: 200, height: 16)
        view.addSubview(notesTitle)
        let (ns, nv) = scrollTextView(editable: false, mono: false, size: 12)
        notesScroll = ns; notesView = nv
        ns.frame = NSRect(x: 20, y: 200, width: W - 40, height: 100)
        ns.autoresizingMask = [.width]
        view.addSubview(ns)
        nv.string = "点击「检查更新」获取最新版本信息。"

        // progress
        progress.style = .bar
        progress.isIndeterminate = false
        progress.minValue = 0; progress.maxValue = 100
        progress.doubleValue = 0
        progress.frame = NSRect(x: 20, y: 312, width: W - 40, height: 16)
        progress.autoresizingMask = [.width]
        view.addSubview(progress)
        statusLabel.frame = NSRect(x: 22, y: 332, width: W - 44, height: 18)
        statusLabel.autoresizingMask = [.width]
        view.addSubview(statusLabel)

        // buttons
        checkBtn = button("检查更新", self, #selector(doCheck))
        updateBtn = button("下载并更新", self, #selector(doUpdate))
        updateBtn.setValue("\r", forKey: "keyEquivalent")
        updateBtn.bezelColor = .controlAccentColor
        rollbackBtn = button("回退上一版本", self, #selector(doRollback))
        diagBtn = button("导出诊断日志", self, #selector(doDiagnose))
        settingsBtn = button("设置", self, #selector(openSettings))
        let btns = [checkBtn!, updateBtn!, rollbackBtn!, diagBtn!, settingsBtn!]
        var x: CGFloat = 20
        for b in btns {
            b.sizeToFit()
            let w = max(b.frame.width + 8, 70)
            b.frame = NSRect(x: x, y: 358, width: w, height: 32)
            x += w + 8
            view.addSubview(b)
        }

        // auto check toggle
        autoSwitch.target = self
        autoSwitch.action = #selector(toggleAuto)
        autoSwitch.controlSize = .small
        autoSwitch.frame = NSRect(x: 20, y: 400, width: 40, height: 22)
        view.addSubview(autoSwitch)
        autoLabel.frame = NSRect(x: 64, y: 402, width: 400, height: 18)
        view.addSubview(autoLabel)

        // log console
        let (ls, lv) = scrollTextView(editable: false, mono: true, size: 11)
        logScroll = ls; logView = lv
        ls.frame = NSRect(x: 20, y: 432, width: W - 40, height: view.bounds.height - 452)
        ls.autoresizingMask = [.width, .height]
        view.addSubview(ls)

        Logger.shared.sink = { [weak self] line in self?.appendLog(line) }
    }

    override func viewDidAppear() {
        super.viewDidAppear()
        appendLog("UniXNU Updater \(CLIENT_VERSION) 已启动")
        refreshAgent()
        refreshESP()
        doCheck()
    }

    // ------------------------------------------------ UI state
    func appendLog(_ line: String) {
        guard let tv = logView else { return }
        let df = DateFormatter(); df.dateFormat = "HH:mm:ss"
        let s = "[\(df.string(from: Date()))] \(line)\n"
        tv.textStorage?.append(NSAttributedString(string: s, attributes: [
            .font: NSFont.monospacedSystemFont(ofSize: 11, weight: .regular), .foregroundColor: NSColor.labelColor]))
        tv.scrollToEndOfDocument(nil)
    }

    func setPhase(_ p: ProgressPhase, _ text: String) {
        statusLabel.stringValue = text
        switch p {
        case .download:
            progress.isIndeterminate = false
            progress.stopAnimation(nil)
        default:
            progress.isIndeterminate = true
            progress.startAnimation(nil)
        }
    }

    func setDownload(_ rec: Int64, _ total: Int64, _ speed: Double) {
        progress.isIndeterminate = false
        if total > 0 {
            let pct = Double(rec) / Double(total) * 100
            progress.doubleValue = pct
            statusLabel.stringValue = String(format: "正在下载 OTA 包… %@ / %@（%.0f%%，%.1f MB/s）", fmtMB(rec), fmtMB(total), pct, speed / 1048576)
        } else {
            statusLabel.stringValue = String(format: "正在下载 OTA 包… %@（%.1f MB/s）", fmtMB(rec), speed / 1048576)
        }
    }

    func setBusy(_ b: Bool) {
        busy = b
        for btn in [checkBtn!, updateBtn!, rollbackBtn!, diagBtn!, settingsBtn!, refreshBtn] { btn.isEnabled = !b }
        autoSwitch.isEnabled = !b
        if !b {
            progress.stopAnimation(nil)
            progress.isIndeterminate = false
            rollbackBtn.isEnabled = espHasBackup
            if rebootPending {
                updateBtn.title = "立即重启生效"
                updateBtn.isEnabled = true
            } else {
                updateBtn.title = "下载并更新"
            }
        }
    }

    func alert(_ title: String, _ msg: String, style: NSAlert.Style = .informational, buttons: [String] = ["好"]) -> NSApplication.ModalResponse {
        let a = NSAlert()
        a.messageText = title
        a.informativeText = msg
        a.alertStyle = style
        for b in buttons { a.addButton(withTitle: b) }
        if let w = view.window { a.beginSheetModal(for: w) { resp in self.sheetDone(resp) } ; return .alertFirstButtonReturn }
        return a.runModal()
    }

    var sheetCompletion: ((NSApplication.ModalResponse) -> Void)? = nil
    func sheetDone(_ r: NSApplication.ModalResponse) { let c = sheetCompletion; sheetCompletion = nil; c?(r) }

    func confirm(_ title: String, _ msg: String, ok: String, completion: @escaping (Bool) -> Void) {
        let a = NSAlert()
        a.messageText = title
        a.informativeText = msg
        a.alertStyle = .warning
        a.addButton(withTitle: ok)
        a.addButton(withTitle: "取消")
        if let w = view.window {
            a.beginSheetModal(for: w) { r in completion(r == .alertFirstButtonReturn) }
        } else {
            completion(a.runModal() == .alertFirstButtonReturn)
        }
    }

    func showError(_ e: Error) {
        let msg = (e as? OtaError)?.message ?? "\(e)"
        statusLabel.stringValue = "出错：" + (msg.components(separatedBy: "\n").first ?? msg)
        progress.stopAnimation(nil)
        progress.isIndeterminate = false
        let a = NSAlert()
        a.messageText = "操作失败"
        a.informativeText = msg
        a.alertStyle = .critical
        a.addButton(withTitle: "好")
        if let w = view.window { a.beginSheetModal(for: w) } else { a.runModal() }
    }

    // ------------------------------------------------ ESP refresh
    @objc func refreshESP() {
        otaQueue.async {
            var root: String? = nil
            var backup = false
            var installed: String? = nil
            var installedBaseOs: String? = nil
            var lockBusy = false
            var discoverErr: String? = nil
            do {
                try UpdateLock.withLock {
                    let esp: Esp
                    do {
                        esp = try findEsp(readOnly: true)
                    } catch let primaryErr {
                        do {
                            esp = try findEsp(readOnly: true, forRollback: true)
                        } catch let fallbackErr {
                            let p = "\(primaryErr)"
                            let f = "\(fallbackErr)"
                            discoverErr = (p == f) ? p : "\(p)（回退探测：\(f)）"
                            throw primaryErr
                        }
                    }
                    defer { esp.close() }
                    root = esp.root
                    backup = hasAnyValidBackupCandidate(esp.root)
                    do {
                        let iv = try installedVersionStrict(esp.root)
                        installed = iv?["version"] as? String
                        installedBaseOs = try iv.flatMap { try strictBaseOs($0, context: VERSION_FILE) }
                    }
                    catch { installed = "版本文件损坏或不可读"; installedBaseOs = nil }
                }
            } catch is OtaLockBusyError {
                lockBusy = true
            } catch {
                if discoverErr == nil { discoverErr = "\(error)" }
            }
            DispatchQueue.main.async {
                if root != nil {
                    self.lastDiscoverErr = nil
                } else if !lockBusy, let msg = discoverErr, msg != self.lastDiscoverErr {
                    self.lastDiscoverErr = msg
                    log("[!] ESP 检测失败: \(msg)")
                }
                self.espRoot = root
                self.espHasBackup = backup
                if let r = root {
                    self.espLabel.stringValue = "已识别 ESP: \(r)"
                    self.espLabel.textColor = .secondaryLabelColor
                } else if lockBusy {
                    self.espLabel.stringValue = "另一个 OTA 任务正在运行，请稍后刷新"
                    self.espLabel.textColor = .systemOrange
                } else {
                    self.espLabel.stringValue = "未检测到 ESP 分区（需在小米平板 macOS 下运行）"
                    self.espLabel.textColor = .systemOrange
                }
                let curTitle = (root == nil || installedBaseOs == nil) ? "当前版本" : "当前版本 · \(installedBaseOs!)"
                self.curVerTitle.stringValue = curTitle
                self.curVerTitle.toolTip = installedBaseOs
                self.curVerLabel.stringValue = root == nil ? "—" : displayVersion(installed)
                if !self.busy { self.rollbackBtn.isEnabled = backup }
            }
        }
    }

    func applyCheck(_ r: CheckResult) {
        lastCheck = r
        latestVerTitle.stringValue = r.baseOs.map { "最新版本 · \($0)" } ?? "最新版本"
        latestVerTitle.toolTip = r.baseOs
        latestVerLabel.stringValue = r.version
        pubLabel.stringValue = "发布时间：" + (localTime(r.manifest["published_at"] as? String).isEmpty ? "—" : localTime(r.manifest["published_at"] as? String))
        if let root = r.espRoot {
            espRoot = root
            espHasBackup = r.hasBackup
            espLabel.stringValue = "已识别 ESP: \(root)"
            espLabel.textColor = .secondaryLabelColor
            curVerTitle.stringValue = r.installedBaseOs.map { "当前版本 · \($0)" } ?? "当前版本"
            curVerTitle.toolTip = r.installedBaseOs
            curVerLabel.stringValue = displayVersion(r.installed)
            if r.vrootCompatible == true {
                compatLabel.stringValue = "● vroot 兼容"
                compatLabel.textColor = .systemGreen
            } else {
                compatLabel.stringValue = "● 需重刷根镜像"
                compatLabel.textColor = .systemRed
            }
        } else {
            espRoot = nil
            espHasBackup = false
            curVerTitle.stringValue = "当前版本"
            curVerTitle.toolTip = nil
            curVerLabel.stringValue = "—"
            compatLabel.stringValue = "● 未检测到 ESP"
            compatLabel.textColor = .systemOrange
        }
        var notes = ""
        if let n = r.manifest["notes"] as? String { notes += n + "\n" }
        notes += "\n版本 \(formatDisplayVersion(r.version, baseOs: r.baseOs))（\(r.manifest["mode"] as? String ?? "")，通道 \(r.manifest["channel"] as? String ?? "")）包含文件：\n"
        if let files = r.manifest["files"] as? [String: Any] {
            for k in files.map({ $0.0 }).sorted() {
                let sz = ((files[k] as? [String: Any])?["size"] as? NSNumber)?.int64Value ?? 0
                notes += String(format: "  • %@  (%.1f KB)\n", k, Double(sz) / 1024)
            }
        }
        if let g = r.manifest["gpuaddon"] as? [String: Any], (g["included"] as? Bool) == false {
            notes += "  • 本版本不含 kernel.macho.gpuaddon，将保留本机现有 gpuaddon\n"
        }
        if r.espRoot == nil { notes += "\n未能确认本机版本，无法判断更新状态。" }
        else if r.recoveryPending { notes += "\n存在未完成的事务，请继续更新或回退。" }
        else { notes += "\n" + (r.updateAvailable ? "有可用更新，点击「下载并更新」安装。" : "当前已是最新版本。") }
        notesView.string = notes
        if !busy { rollbackBtn.isEnabled = espHasBackup }
    }

    // ------------------------------------------------ actions
    @objc func doCheck() {
        runCheck(allowModifiedConfig: false)
    }

    private func runCheck(allowModifiedConfig: Bool) {
        if busy { return }
        setBusy(true)
        lastCheck = nil
        statusLabel.stringValue = "正在检查更新…"
        progress.isIndeterminate = true
        progress.startAnimation(nil)
        let cfgPath = configOverride
        let rep = GUIProgress(self)
        otaQueue.async {
            do {
                let cfg = try loadConfig(cfgPath)
                let r = try opCheck(cfg, allowModifiedConfig: allowModifiedConfig, reporter: rep)
                DispatchQueue.main.async {
                    self.applyCheck(r)
                    self.setBusy(false)
                    self.progress.doubleValue = 0
                    if r.espRoot == nil {
                        self.statusLabel.stringValue = "已获取最新版本 \(r.version)；未检测到 ESP 分区（需在小米平板 macOS 下运行）"
                    } else if r.recoveryPending {
                        self.statusLabel.stringValue = "存在未完成的事务，请继续更新或回退"
                    } else if r.updateAvailable {
                        let note = r.modifiedConfig ? "（仅 unixnu.toml 已本地修改，更新前将另存备份）" : ""
                        self.statusLabel.stringValue = "发现新版本 \(r.version)" + (r.vrootCompatible == false ? "，但 vroot 不兼容，需重刷根镜像" : "，可点击「下载并更新」" + note)
                    } else {
                        self.statusLabel.stringValue = "当前已是最新版本"
                    }
                }
            } catch let e as ModifiedConfigError {
                DispatchQueue.main.async {
                    self.setBusy(false)
                    self.progress.doubleValue = 0
                    self.confirm("检测到本地修改的启动配置", e.message + "\n\n是否先继续检查，并在更新前自动另存备份后按当前配置快照继续？", ok: "继续检查") { ok in
                        if ok { self.runCheck(allowModifiedConfig: true) }
                        else { self.statusLabel.stringValue = "已取消，请先恢复原版 unixnu.toml" }
                    }
                }
            } catch {
                DispatchQueue.main.async { self.operationFailed(error) }
            }
        }
    }

    @objc func doUpdate() {
        if rebootPending { askReboot(); return }
        if busy { return }
        guard let checked = lastCheck, checked.espRoot != nil, let hash = checked.manifest["_manifest_sha256"] as? String else {
            doCheck()
            return
        }
        let target = checked.version
        let modWarn = checked.modifiedConfig
            ? "\n\n注意：当前 EFI/UniXNU/unixnu.toml 与 ota-version.json 不一致。更新前会另存一份 unixnu.toml.bak-pre-ota-* 备份，并用新版本的 unixnu.toml 覆盖。"
            : ""
        confirm("下载并更新", "将下载并安装 \(target)。\n\n更新前会自动备份当前版本，可随时「回退上一版本」；scratch-data.img 与用户数据不会被改动。\(modWarn)\n\n是否继续？", ok: "开始更新") { ok in
            if ok { self.startUpdate(target, hash, allowModifiedConfig: checked.modifiedConfig, modifiedTomlSha: checked.modifiedConfigTomlSha) }
        }
    }

    func startUpdate(_ target: String, _ hash: String, allowModifiedConfig: Bool = false, modifiedTomlSha: String? = nil) {
        setBusy(true)
        isWriting = true
        progress.doubleValue = 0
        statusLabel.stringValue = "准备更新…"
        let cfgPath = configOverride
        let rep = GUIProgress(self)
        otaQueue.async {
            do {
                let cfg = try loadConfig(cfgPath)
                var o = UpdateOptions()
                o.confirmedVersion = target
                o.confirmedManifest = hash
                o.allowModifiedConfig = allowModifiedConfig
                o.confirmedModifiedTomlSha = modifiedTomlSha
                let outcome = try opUpdate(cfg, o, reporter: rep)
                DispatchQueue.main.async {
                    self.isWriting = false
                    self.setBusy(false)
                    self.progress.isIndeterminate = false
                    switch outcome {
                    case .installed(let v):
                        self.progress.doubleValue = 100
                        self.statusLabel.stringValue = "已安装 \(v)，重启后生效"
                        self.rebootPending = true
                        self.curVerLabel.stringValue = v
                        self.espHasBackup = true
                        self.setBusy(false)
                        self.askReboot()
                    case .upToDate(let v):
                        self.progress.doubleValue = 0
                        self.statusLabel.stringValue = "当前已是最新版本 \(v)，无需更新"
                    case .dryRunOK:
                        self.statusLabel.stringValue = "检查通过（dry-run）"
                    case .skippedChannel:
                        self.statusLabel.stringValue = "更新通道不匹配，已跳过"
                    }
                    self.refreshESP()
                }
            } catch {
                DispatchQueue.main.async { self.isWriting = false; self.progress.doubleValue = 0; self.operationFailed(error) }
            }
        }
    }

    private func operationFailed(_ error: Error) {
        lastCheck = nil
        espHasBackup = false
        setBusy(false)
        refreshESP()
        showError(error)
    }

    func askReboot() {
        confirm("更新已完成", "macOS 系统组件已更新，重启后生效。你的个人数据和软件都会保留。\n\n是否现在重启？", ok: "立即重启") { ok in
            if ok {
                log("[i] 用户选择立即重启")
                self.otaQueue.async { requestReboot() }
            } else {
                log("[i] 用户选择稍后重启")
                self.statusLabel.stringValue = "已安装完成，稍后重启后生效"
            }
        }
    }

    @objc func doRollback() {
        if busy { return }
        confirm("回退上一版本", "将按事务记录选择完整备份，恢复系统载荷、unixnu.toml 和许可证。\n\nscratch-data.img 与用户数据不会被改动。是否继续？", ok: "回退") { ok in
            if ok { self.startRollback() }
        }
    }

    func startRollback() {
        setBusy(true)
        isWriting = true
        statusLabel.stringValue = "正在回退到上一版本…"
        progress.isIndeterminate = true
        progress.startAnimation(nil)
        otaQueue.async {
            do {
                let v = try opRollback()
                DispatchQueue.main.async {
                    self.isWriting = false
                    self.setBusy(false)
                    self.statusLabel.stringValue = "已回退到 \(v)，重启后生效"
                    self.rebootPending = true
                    self.setBusy(false)
                    self.refreshESP()
                    self.confirm("回退完成", "已回退到上一版本（\(v)）。重启后生效。\n\n是否现在重启？", ok: "立即重启") { ok in
                        if ok { self.otaQueue.async { requestReboot() } }
                    }
                }
            } catch {
                DispatchQueue.main.async { self.isWriting = false; self.operationFailed(error) }
            }
        }
    }

    @objc func doDiagnose() {
        if busy { return }
        setBusy(true)
        statusLabel.stringValue = "正在导出诊断日志…"
        progress.isIndeterminate = true
        progress.startAnimation(nil)
        let cfgPath = configOverride
        otaQueue.async {
            do {
                let cfg = try loadConfig(cfgPath)
                let out = try opDiagnose(cfg, out: nil)
                DispatchQueue.main.async {
                    self.setBusy(false)
                    self.statusLabel.stringValue = "诊断日志已导出: \(out)"
                    NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: out)])
                }
            } catch {
                DispatchQueue.main.async { self.setBusy(false); self.showError(error) }
            }
        }
    }

    private func refreshAgent() {
        let mode = launchAgentMode()
        autoSwitch.state = mode == .off ? .off : .on
        autoLabel.stringValue = mode == .install ? "已有后台自动安装任务（关闭后可改为仅检查）" : "后台自动检查更新（登录时及每 6 小时）"
    }

    @objc func toggleAuto() {
        let enable = autoSwitch.state == .on
        do {
            try setLaunchAgent(enable, config: configOverride)
            refreshAgent()
            statusLabel.stringValue = enable ? "已开启后台自动检查（开机及每 6 小时）" : "已关闭后台自动检查"
        } catch {
            showError(error)
            refreshAgent()
        }
    }

    @objc func openSettings() {
        let sc = SettingsViewController()
        sc.configOverride = configOverride
        sc.onSaved = { [weak self] in self?.appendLog("设置已保存，重新检查更新…"); self?.doCheck() }
        settingsController = sc
        presentAsSheet(sc)
    }
}

// ------------------------------------------------------------------ settings sheet
final class SettingsViewController: NSViewController {
    var configOverride: String? = nil
    var onSaved: (() -> Void)? = nil
    var authHostsWasInvalid = false
    var loadedAuthHostsText = ""
    var loadedRawAuthHosts: Any? = nil
    var fields: [String: NSTextField] = [:]
    let pathLabel = label("", size: 11, color: .secondaryLabelColor)

    override func loadView() {
        let v = FlippedView(frame: NSRect(x: 0, y: 0, width: 560, height: 420))
        view = v
        let title = label("设置", size: 18, weight: .bold)
        title.frame = NSRect(x: 20, y: 16, width: 300, height: 24)
        v.addSubview(title)
        let rows: [(String, String, String)] = [
            ("github_repo", "GitHub 仓库", "例如 zus12873/unixnu-huanmeng"),
            ("mirrors", "国内镜像（每行一个）", "https://gh-proxy.com/"),
            ("base_url", "私有更新地址 base_url（可选）", "https://example.com/unixnu-ota/"),
            ("auth_token", "Bearer Token（可选）", ""),
            ("auth_hosts", "允许携带 Token 的主机（逗号分隔，可选）", ""),
            ("manifest_urls", "自定义 manifest 地址（每行一个，优先，可选）", ""),
        ]
        var y: CGFloat = 56
        for (key, title, ph) in rows {
            let l = label(title, size: 12)
            l.frame = NSRect(x: 20, y: y + 3, width: 230, height: 18)
            v.addSubview(l)
            let multi = key == "mirrors" || key == "manifest_urls"
            let h: CGFloat = multi ? 52 : 24
            let f: NSTextField
            if key == "auth_token" {
                f = NSSecureTextField(frame: NSRect(x: 255, y: y, width: 285, height: h))
            } else if multi {
                let tf = NSTextField(frame: NSRect(x: 255, y: y, width: 285, height: h))
                tf.usesSingleLineMode = false
                tf.cell?.wraps = true
                tf.cell?.isScrollable = false
                f = tf
            } else {
                f = NSTextField(frame: NSRect(x: 255, y: y, width: 285, height: h))
            }
            f.placeholderString = ph
            f.font = NSFont.systemFont(ofSize: 12)
            v.addSubview(f)
            fields[key] = f
            y += h + 10
        }
        pathLabel.frame = NSRect(x: 20, y: y + 4, width: 520, height: 16)
        v.addSubview(pathLabel)
        let save = button("保存", self, #selector(save))
        save.setValue("\r", forKey: "keyEquivalent")
        save.frame = NSRect(x: 450, y: y + 30, width: 90, height: 30)
        v.addSubview(save)
        let cancel = button("取消", self, #selector(cancel))
        cancel.setValue("\u{1b}", forKey: "keyEquivalent")
        cancel.frame = NSRect(x: 350, y: y + 30, width: 90, height: 30)
        v.addSubview(cancel)
        let reset = button("恢复默认", self, #selector(resetDefaults))
        reset.frame = NSRect(x: 20, y: y + 30, width: 100, height: 30)
        v.addSubview(reset)
        v.frame.size.height = y + 76
        loadValues()
    }

    func loadValues() {
        do {
            let cfg = try loadConfig(configOverride)
            fields["github_repo"]?.stringValue = cfg.githubRepo
            fields["mirrors"]?.stringValue = cfg.mirrors.joined(separator: "\n")
            fields["base_url"]?.stringValue = cfg.baseURL
            fields["auth_token"]?.stringValue = cfg.configAuthToken
            fields["auth_hosts"]?.stringValue = cfg.authHosts.joined(separator: ", ")
            fields["manifest_urls"]?.stringValue = cfg.manifestURLs.joined(separator: "\n")
            authHostsWasInvalid = !cfg.authHostsValid
            loadedRawAuthHosts = cfg.dict["auth_hosts"]
            loadedAuthHostsText = fields["auth_hosts"]?.stringValue ?? ""
            if !cfg.authHostsValid {
                pathLabel.stringValue = "警告：当前配置 auth_hosts 为 null/非法（已禁止发送令牌）；未修改此栏时保存将保持禁止状态"
            } else {
                pathLabel.stringValue = "当前配置：\(cfg.path.isEmpty ? "内置默认" : cfg.path)"
            }
        } catch {
            pathLabel.stringValue = "读取配置失败：\(error)"
        }
    }

    @objc func resetDefaults() {
        fields["github_repo"]?.stringValue = "zus12873/unixnu-huanmeng"
        fields["mirrors"]?.stringValue = "https://gh-proxy.com/\nhttps://ghfast.top/"
        fields["base_url"]?.stringValue = ""
        fields["auth_token"]?.stringValue = ""
        fields["auth_hosts"]?.stringValue = ""
        authHostsWasInvalid = false
        fields["manifest_urls"]?.stringValue = ""
    }

    func lines(_ s: String) -> [String] {
        s.components(separatedBy: CharacterSet(charactersIn: "\n,; ")).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    @objc func save() {
        do {
            var base = (try? loadConfig(configOverride))?.dict ?? DEFAULT_CONFIG
            base = base.filter { !$0.0.hasPrefix("_") }
            base["github_repo"] = fields["github_repo"]?.stringValue.trimmingCharacters(in: .whitespaces) ?? ""
            base["mirrors"] = lines(fields["mirrors"]?.stringValue ?? "")
            base["base_url"] = fields["base_url"]?.stringValue.trimmingCharacters(in: .whitespaces) ?? ""
            base["auth_token"] = fields["auth_token"]?.stringValue ?? ""
            let curAuthText = fields["auth_hosts"]?.stringValue ?? ""
            if curAuthText == loadedAuthHostsText, let rawAH = loadedRawAuthHosts {
                base["auth_hosts"] = rawAH
            } else if authHostsWasInvalid && curAuthText == loadedAuthHostsText {
                base["auth_hosts"] = NSNull()
            } else {
                base["auth_hosts"] = lines(curAuthText)
            }
            base["manifest_urls"] = lines(fields["manifest_urls"]?.stringValue ?? "")
            let targetCfgPath = (configOverride != nil && !configOverride!.isEmpty) ? configOverride! : USER_CONFIG
            try FM.createDirectory(atPath: (targetCfgPath as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
            try writeJSONAtomic(targetCfgPath, base, mode: 0o600)
            if let t = base["auth_token"] as? String, !t.isEmpty { Logger.shared.secrets.append(t) }
            log("[OK] 设置已保存到 \(targetCfgPath)")
            dismiss(nil)
            onSaved?()
        } catch {
            let a = NSAlert(); a.messageText = "保存失败"; a.informativeText = "\(error)"; a.runModal()
        }
    }

    @objc func cancel() { dismiss(nil) }
}

// ------------------------------------------------------------------ app delegate
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    var window: NSWindow!
    let vc = MainViewController()
    let cliArgs: CLIArgs
    init(_ args: CLIArgs) { self.cliArgs = args; super.init() }

    func applicationDidFinishLaunching(_ notification: Notification) {
        vc.configOverride = cliArgs.config
        buildMenu()
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 700, height: 600),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable],
                          backing: .buffered, defer: false)
        window.title = "UniXNU Updater"
        window.contentMinSize = NSSize(width: 680, height: 560)
        window.contentViewController = vc
        window.setContentSize(NSSize(width: 700, height: 600))
        window.center()
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    private func alertWriteInProgress() {
        let a = NSAlert()
        a.messageText = "正在写入系统更新"
        a.informativeText = "当前正在写入或回退系统引导文件，请等待操作完成后再退出，以免造成系统文件不一致。"
        a.alertStyle = .warning
        a.addButton(withTitle: "继续等待")
        if let w = window { a.beginSheetModal(for: w, completionHandler: nil) } else { a.runModal() }
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if vc.isWriting {
            alertWriteInProgress()
            return false
        }
        return true
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if vc.isWriting {
            alertWriteInProgress()
            return .terminateCancel
        }
        // close any open sheet (e.g. 设置) so Cmd-Q / quit always works
        if let w = window, let sheet = w.attachedSheet {
            w.endSheet(sheet)
            sheet.orderOut(nil)
        }
        return .terminateNow
    }

    func buildMenu() {
        let main = NSMenu()
        let appItem = NSMenuItem(); main.addItem(appItem)
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "关于 UniXNU Updater", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "隐藏 UniXNU Updater", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        appMenu.addItem(withTitle: "退出 UniXNU Updater", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu
        let editItem = NSMenuItem(); main.addItem(editItem)
        let edit = NSMenu(title: "编辑")
        edit.addItem(withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "拷贝", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = edit
        let winItem = NSMenuItem(); main.addItem(winItem)
        let win = NSMenu(title: "窗口")
        win.addItem(withTitle: "最小化", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        win.addItem(withTitle: "关闭", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        winItem.submenu = win
        NSApp.mainMenu = main
        NSApp.windowsMenu = win
    }
}
