import Foundation

// ------------------------------------------------------------------ diagnose
func cmdOut(_ exe: String, _ args: [String]) -> String {
    let r = runProc(exe, args, timeout: 60)
    return r.outStr
}

func timestampCompact() -> String {
    let f = DateFormatter(); f.dateFormat = "yyyyMMdd-HHmmss"
    return f.string(from: Date())
}

func opDiagnose(_ cfg: OTAConfig, out explicitOut: String?) throws -> String {
    return try UpdateLock.withLock {
        try opDiagnoseLocked(cfg, out: explicitOut)
    }
}

private func opDiagnoseLocked(_ cfg: OTAConfig, out explicitOut: String?) throws -> String {
    var out = explicitOut ?? ""
    if out.isEmpty {
        let desk = HOME + "/Desktop"
        try? FM.createDirectory(atPath: desk, withIntermediateDirectories: true)
        out = desk + "/unixnu-ota-diag-\(timestampCompact()).zip"
    }
    if !(out as NSString).isAbsolutePath { out = FM.currentDirectoryPath + "/" + out }
    // Check output path BEFORE running any system/disk commands (N06/M3-07)
    var st = stat()
    if lstat(out, &st) == 0 {
        throw OtaError("诊断输出路径已存在（拒绝覆盖现有文件/目录/符号链接）: \(out)")
    }
    let outParent = (out as NSString).deletingLastPathComponent
    var parentIsDir: ObjCBool = false
    guard FM.fileExists(atPath: outParent, isDirectory: &parentIsDir), parentIsDir.boolValue else {
        throw OtaError("诊断输出目录不存在: \(outParent)")
    }

    var allSecrets: [String] = []
    for s in Logger.shared.secrets + [cfg.authToken, cfg.configAuthToken, cfg.envAuthToken] where !s.isEmpty {
        if !allSecrets.contains(s) { allSecrets.append(s) }
    }
    allSecrets.sort { $0.utf8.count > $1.utf8.count }

    // Single-pass non-reentrant scanner so tokens like "redacted" or "***" NEVER loop infinitely (M3-06)
    func redactDataSinglePass(_ data: Data) -> Data {
        if allSecrets.isEmpty || data.isEmpty { return data }
        let bytes = [UInt8](data)
        let pats = allSecrets.map { [UInt8]($0.utf8) }.filter { !$0.isEmpty }
        let marker: String = {
            for cand in ["***redacted***", "<MASKED_TOKEN>", "<OTA_SECRET_0>", "<OTA_SECRET_1>", "<X_MASK_99>"] {
                if !allSecrets.contains(where: { !$0.isEmpty && cand.contains($0) }) { return cand }
            }
            return "<M_\(UUID().uuidString.prefix(8))>"
        }()
        let repl = [UInt8](marker.utf8)
        var res: [UInt8] = []
        res.reserveCapacity(bytes.count)
        var i = 0
        let n = bytes.count
        while i < n {
            var matchedLen = 0
            for pat in pats {
                let m = pat.count
                if i + m <= n {
                    var ok = true
                    for j in 0..<m {
                        if bytes[i + j] != pat[j] { ok = false; break }
                    }
                    if ok { matchedLen = m; break }
                }
            }
            if matchedLen > 0 {
                res.append(contentsOf: repl)
                i += matchedLen
            } else {
                res.append(bytes[i])
                i += 1
            }
        }
        return Data(res)
    }

    func redactTextSinglePass(_ text: String) -> String {
        String(decoding: redactDataSinglePass(Data(text.utf8)), as: UTF8.self)
    }

    let stage = try makeTempDir("unixnu-ota-diag-")
    defer { try? FM.removeItem(atPath: stage) }
    func put(_ rel: String, _ text: String) {
        let safeRel = redactTextSinglePass(rel)
        let p = join(stage, safeRel)
        try? FM.createDirectory(atPath: (p as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
        try? redactTextSinglePass(text).write(toFile: p, atomically: true, encoding: .utf8)
    }
    func putFile(_ src: String, _ rel: String) {
        guard let data = FM.contents(atPath: src) else { return }
        let safeRel = redactTextSinglePass(rel)
        let p = join(stage, safeRel)
        try? FM.createDirectory(atPath: (p as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
        try? redactDataSinglePass(data).write(to: URL(fileURLWithPath: p))
    }
    var esp: Esp? = nil
    var espErr: String? = nil
    do { esp = try findEsp(readOnly: true) } catch { espErr = "\(error)" }
    defer { esp?.close() }
    let outReal = URL(fileURLWithPath: outParent).resolvingSymlinksInPath().path
    if let e = esp {
        let espReal = URL(fileURLWithPath: e.root).resolvingSymlinksInPath().path
        if outReal == espReal || outReal.hasPrefix(espReal + "/") {
            throw OtaError("禁止将诊断包写入 macos_esp 分区内部: \(out)")
        }
    }
    // Even if ESP discovery failed (e.g. corrupt ESP or multi-candidate), refuse writing inside any volume containing EFI/UniXNU
    var walkDir = outReal
    while true {
        let unixnuDir = join(walkDir, "EFI/UniXNU")
        var marker = stat()
        if lstat(unixnuDir, &marker) == 0 || errno != ENOENT {
            throw OtaError("禁止将诊断包写入疑似 macos_esp 分区内部（\(walkDir)）: \(out)")
        }
        let parentWalk = (walkDir as NSString).deletingLastPathComponent
        if parentWalk == walkDir || parentWalk.isEmpty { break }
        walkDir = parentWalk
    }

    put("diagnose-info.txt", "generated: \(nowISO())\nclient: UniXNU Updater \(CLIENT_VERSION)\nesp: \(esp?.root ?? "None")\nesp_error: \(espErr ?? "None")\n")
    put("system/uname.txt", cmdOut("/usr/bin/uname", ["-a"]))
    put("system/sw_vers.txt", cmdOut("/usr/bin/sw_vers", []))
    put("system/diskutil-list.txt", cmdOut("/usr/sbin/diskutil", ["list"]))
    put("system/mount.txt", cmdOut("/sbin/mount", []))
    put("system/df.txt", cmdOut("/bin/df", ["-h"]))
    if isRegularFile(LOG_PATH) { putFile(LOG_PATH, "logs/unixnu-ota.log") }
    if isRegularFile(LAUNCH_PLIST) { putFile(LAUNCH_PLIST, "config/\(LAUNCH_LABEL).plist") }
    if let jd = try? jsonData(redactedConfig(cfg)), let s = String(data: jd, encoding: .utf8) {
        put("config/config.redacted.json", s)
    }
    if let e = esp {
        let root = e.root
        var listing: [String] = []
        var hashes: [String] = []
        if let en = FM.enumerator(atPath: root) {
            for case let rel as String in en {
                let fn = (rel as NSString).lastPathComponent
                if rel.components(separatedBy: "/").contains(where: { $0.hasPrefix(".") }) { continue }
                let p = join(root, rel)
                var isDir: ObjCBool = false
                FM.fileExists(atPath: p, isDirectory: &isDir)
                var fst = stat()
                if lstat(p, &fst) != 0 { continue }
                if isDir.boolValue || !isRegularFile(p) { continue }
                let df = DateFormatter(); df.dateFormat = "yyyy-MM-dd HH:mm:ss"
                let mt = df.string(from: Date(timeIntervalSince1970: TimeInterval(fst.st_mtimespec.tv_sec)))
                listing.append(String(format: "%12lld  %@  %@", fst.st_size, mt, rel))
                let low = fn.lowercased()
                let small = fst.st_size <= 4 << 20
                if small && ([".toml", ".cfg", ".json", ".txt", ".log", ".prev"].contains(where: { low.hasSuffix($0) }) || low.contains("log")) {
                    putFile(p, "macos_esp/" + rel)
                }
                if rel.hasPrefix(UNIXNU) && fst.st_size <= 512 << 20 && !fn.hasPrefix("._") && isRegularFile(p) {
                    hashes.append("\(sha256File(p) ?? "?")  \(rel)")
                }
            }
        }
        // Payloads listing + sizes
        var pl: [String] = []
        for sub in ["Payloads", "Payloads.prev"] {
            let dir = join(root, UNIXNU + "/" + sub)
            if let items = try? FM.contentsOfDirectory(atPath: dir) {
                for fn in items.sorted() {
                    let p = join(dir, fn)
                    pl.append(String(format: "%12lld  %@", fileSize(p), "EFI/UniXNU/\(sub)/\(fn)"))
                }
            }
        }
        put("macos_esp-payloads-listing.txt", pl.joined(separator: "\n") + "\n")
        put("macos_esp-listing.txt", listing.sorted { ($0.components(separatedBy: "  ").last ?? "") < ($1.components(separatedBy: "  ").last ?? "") }.joined(separator: "\n") + "\n")
        put("macos_esp-unixnu-sha256.txt", hashes.sorted { ($0.components(separatedBy: "  ").last ?? "") < ($1.components(separatedBy: "  ").last ?? "") }.joined(separator: "\n") + "\n")
    }
    let tmpZip = join(outParent, ".unixnu-diag-\(UUID().uuidString).zip")
    defer { try? FM.removeItem(atPath: tmpZip) }
    // zip MUST run inside the staging dir, otherwise "." would archive the current directory
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/zip")
    p.arguments = ["-r", "-X", "-q", tmpZip, "."]
    p.currentDirectoryURL = URL(fileURLWithPath: stage)
    p.standardOutput = FileHandle.nullDevice
    p.standardError = FileHandle.nullDevice
    let zsem = DispatchSemaphore(value: 0)
    p.terminationHandler = { _ in zsem.signal() }
    try p.run()
    if zsem.wait(timeout: .now() + 60.0) == .timedOut {
        if p.isRunning { p.terminate() }
        if zsem.wait(timeout: .now() + 2.0) == .timedOut, p.isRunning { kill(p.processIdentifier, SIGKILL) }
        throw OtaError("诊断包打包超时: \(out)")
    }
    guard p.terminationStatus == 0, isRegularFile(tmpZip) else { throw OtaError("诊断包创建失败: \(out)") }
    let tz = runProc("/usr/bin/unzip", ["-t", tmpZip])
    if tz.code != 0 { throw OtaError("诊断包校验失败: \(out)") }
    let zlist = runProc("/usr/bin/unzip", ["-Z1", tmpZip])
    if zlist.code != 0 { throw OtaError("诊断包条目列表读取失败: \(out)") }
    let n = zlist.outStr.split(separator: "\n").count
    // M3-06: Scan BOTH entry names AND contents for ALL secrets BEFORE committing to final output path
    if !allSecrets.isEmpty {
        let scan = runProc("/usr/bin/unzip", ["-p", tmpZip])
        if scan.code != 0 {
            throw OtaError("诊断包内容扫描失败，已停止（未写入目标路径）")
        }
        for sec in allSecrets {
            let pat = Data(sec.utf8)
            if zlist.out.range(of: pat) != nil {
                throw OtaError("诊断包文件名中检测到未脱敏令牌，已停止（未写入目标路径）")
            }
            if scan.out.range(of: pat) != nil {
                throw OtaError("诊断包内容中检测到未脱敏令牌，已停止（未写入目标路径）")
            }
        }
    }
    chmod(tmpZip, 0o600)
    if Darwin.link(tmpZip, out) != 0 {
        let e = errno
        if e == EEXIST {
            throw OtaError("诊断输出目标已存在（可能被并发创建），拒绝覆盖: \(out)")
        }
        throw OtaError("诊断包原子提交失败: \(out) (\(String(cString: strerror(e))))")
    }
    _ = Darwin.unlink(tmpZip)
    try fsyncDir(outParent)
    log("[OK] 诊断日志已导出: \(out)（\(n) 个文件）。请把它发给售后。")
    print(out)
    return out
}

// ------------------------------------------------------------------ launch agent
enum AgentMode { case off, check, install }

func launchAgentMode() -> AgentMode {
    guard let data = FM.contents(atPath: LAUNCH_PLIST),
          let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
          let args = plist["ProgramArguments"] as? [String] else { return .off }
    if args.contains("update") && args.contains("--yes") { return .install }
    return args.contains("--background-check") || args.contains("check") ? .check : .off
}

func xmlEscape(_ s: String) -> String {
    s.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;").replacingOccurrences(of: ">", with: "&gt;")
}

func setLaunchAgent(_ enable: Bool, config: String? = nil) throws {
    let uid = getuid()
    func stopAgent() throws {
        let label = "gui/\(uid)/\(LAUNCH_LABEL)"
        let stopped = runProc("/bin/launchctl", ["bootout", label])
        if stopped.code == 0 || stopped.code == 113 { return }
        let status = runProc("/bin/launchctl", ["print", label])
        if status.code == 113 { return }
        let unloaded = runProc("/bin/launchctl", ["unload", "-w", LAUNCH_PLIST])
        guard unloaded.code == 0 else { throw OtaError("无法停止后台任务: \(stopped.errStr) \(unloaded.errStr)") }
    }
    if enable {
        guard let exe = Bundle.main.executablePath else { throw OtaError("无法确定程序路径") }
        var args = [exe, "--background-check"]
        if let c = config ?? ProcessInfo.processInfo.environment["UNIXNU_OTA_LAUNCH_CONFIG"], !c.isEmpty {
            args += ["--config", URL(fileURLWithPath: c).standardizedFileURL.path]
        }
        let arr = args.map { "    <string>\(xmlEscape($0))</string>" }.joined(separator: "\n")
        let plist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
          <key>Label</key>
          <string>\(LAUNCH_LABEL)</string>
          <key>ProgramArguments</key>
          <array>
        \(arr)
          </array>
          <key>RunAtLoad</key>
          <true/>
          <key>StartInterval</key>
          <integer>21600</integer>
          <key>StandardOutPath</key>
          <string>\(xmlEscape(HOME))/Library/Logs/unixnu-ota.log</string>
          <key>StandardErrorPath</key>
          <string>\(xmlEscape(HOME))/Library/Logs/unixnu-ota.log</string>
          <key>ProcessType</key>
          <string>Background</string>
          <key>LowPriorityIO</key>
          <true/>
        </dict>
        </plist>

        """
        try FM.createDirectory(atPath: (LAUNCH_PLIST as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
        try FM.createDirectory(atPath: HOME + "/Library/Logs", withIntermediateDirectories: true)
        try stopAgent()
        try plist.write(toFile: LAUNCH_PLIST, atomically: true, encoding: .utf8)
        let lint = runProc("/usr/bin/plutil", ["-lint", LAUNCH_PLIST])
        if lint.code != 0 { throw OtaError("后台任务配置无效: \(lint.outStr)") }
        let b = runProc("/bin/launchctl", ["bootstrap", "gui/\(uid)", LAUNCH_PLIST])
        if b.code != 0 {
            let l = runProc("/bin/launchctl", ["load", "-w", LAUNCH_PLIST])
            if l.code != 0 {
                try FM.removeItem(atPath: LAUNCH_PLIST)
                throw OtaError("launchctl 加载失败: \(b.errStr) \(l.errStr)")
            }
        }
        log("[OK] 已开启后台自动检查（登录时 + 每 6 小时）: \(LAUNCH_PLIST)")
    } else {
        try stopAgent()
        if FM.fileExists(atPath: LAUNCH_PLIST) { try FM.removeItem(atPath: LAUNCH_PLIST) }
        log("[OK] 已关闭后台自动检查")
    }
}

func backgroundCheck(_ cfg: OTAConfig) -> Int32 {
    log("[bg] 后台检查更新开始")
    do {
        let res = try opCheck(cfg, reporter: nil)
        if res.espRoot == nil { log("[bg] 未找到 ESP，跳过"); return 2 }
        if res.recoveryPending { log("[bg] 存在未完成的 OTA 事务"); return 2 }
        if !res.updateAvailable { log("[bg] 已是最新版本"); return 0 }
        if res.vrootCompatible == false {
            log("[bg] 有新版本 \(res.version)，但 vroot 不兼容（需重刷根镜像），不自动安装")
            return 0
        }
        let dispVer = formatDisplayVersion(res.version, baseOs: res.baseOs)
        log("[bg] 发现可用新版本 \(dispVer)（仅检查并提醒，不自动写入系统分区）")
        _ = notifyDialog("UniXNU 发现新版本", "检测到新的 macOS 系统组件版本 \(dispVer)。\n请打开 UniXNU Updater 查看更新说明并手动确认安装。", ["好"], default: "好")
        return 0
    } catch {
        log("[bg][ERROR] \(error)")
        fputs("[bg][ERROR] \(error)\n", stderr)
        return 2
    }
}
