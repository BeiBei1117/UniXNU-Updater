import Foundation
import AppKit

// ------------------------------------------------------------------ CLI
let USAGE = """
UniXNU Updater \(CLIENT_VERSION) — 小米平板 6S Pro macOS 系统更新
用法:
  "UniXNU Updater"                                   打开图形界面
  "UniXNU Updater" --check [--config FILE] [--json]
        检查更新：退出码 0 = 已是最新，10 = 有可用更新，其他 = 出错
  "UniXNU Updater" --update [--dry-run] [--force] [--force-vroot] [--allow-modified-config] [--config FILE]
  "UniXNU Updater" --rollback
  "UniXNU Updater" --diagnose [--out ZIP]
  "UniXNU Updater" --background-check [--config FILE]
  "UniXNU Updater" --install-launch-agent | --uninstall-launch-agent
  "UniXNU Updater" --status
"""

struct CLIArgs {
    var mode: String? = nil
    var config: String? = nil
    var out: String? = nil
    var dryRun = false
    var force = false
    var forceVroot = false
    var allowModifiedConfig = false
    var json = false
    var gui = false
}

func parseCLI(_ argv: [String]) throws -> CLIArgs {
    var a = CLIArgs()
    var i = 0
    let modes = ["--check", "--update", "--rollback", "--diagnose", "--background-check", "--install-launch-agent",
                 "--uninstall-launch-agent", "--status", "--help", "-h"]
    while i < argv.count {
        let x = argv[i]
        func val() throws -> String {
            i += 1
            guard i < argv.count else { throw OtaError("\(x) 需要一个参数") }
            return argv[i]
        }
        if modes.contains(x) { a.mode = x }
        else if x == "--config" { a.config = try val() }
        else if x == "--out" { a.out = try val() }
        else if x == "--dry-run" { a.dryRun = true }
        else if x == "--force" { a.force = true }
        else if x == "--force-vroot" { a.forceVroot = true }
        else if x == "--allow-modified-config" { a.allowModifiedConfig = true }
        else if x == "--json" { a.json = true }
        else if x == "--gui" { a.gui = true }
        else if x.hasPrefix("-psn_") { }
        else { throw OtaError("未知参数: \(x)") }
        i += 1
    }
    if a.dryRun && a.mode != "--update" {
        throw OtaError("--dry-run 仅支持与 --update 组合使用，拒绝在 \(a.mode ?? "默认") 模式下继续")
    }
    if a.allowModifiedConfig && a.mode != "--update" {
        throw OtaError("--allow-modified-config 仅支持与 --update 组合使用，拒绝在 \(a.mode ?? "默认") 模式下继续")
    }
    return a
}

func runCLI(_ a: CLIArgs) -> Int32 {
    do {
        switch a.mode ?? "" {
        case "--help", "-h":
            print(USAGE); return 0
        case "--check":
            let cfg = try loadConfig(a.config)
            let r = try opCheck(cfg, reporter: nil)
            if a.json {
                let o: [String: Any] = ["recovery_pending": r.recoveryPending, "latest": r.version, "latest_epoch": r.versionEpoch,
                                        "latest_base_os": r.baseOs ?? NSNull(),
                                        "installed": r.installed ?? NSNull(), "installed_epoch": r.installedEpoch,
                                        "installed_base_os": r.installedBaseOs ?? NSNull(),
                                        "update_available": r.updateAvailable,
                                        "vroot_compatible": r.vrootCompatible ?? NSNull(), "esp": r.espRoot ?? NSNull()]
                if let dd = try? JSONSerialization.data(withJSONObject: o, options: [.sortedKeys]) { print(String(decoding: dd, as: UTF8.self)) }
            }
            if r.espRoot == nil {
                fputs("[!] 未能确认本机 macos_esp，无法判断是否可安装更新\n", stderr)
                return 2
            }
            if r.recoveryPending { return 2 }
            return r.updateAvailable ? 10 : 0
        case "--update":
            let cfg = try loadConfig(a.config)
            var o = UpdateOptions()
            o.dryRun = a.dryRun; o.force = a.force; o.forceVroot = a.forceVroot; o.allowModifiedConfig = a.allowModifiedConfig
            _ = try opUpdate(cfg, o, reporter: nil)
            return 0
        case "--rollback":
            _ = try opRollback()
            return 0
        case "--diagnose":
            let cfg = try loadConfig(a.config)
            _ = try opDiagnose(cfg, out: a.out)
            return 0
        case "--background-check":
            Logger.shared.quiet = true
            let cfg = try loadConfig(a.config)
            return backgroundCheck(cfg)
        case "--install-launch-agent":
            try setLaunchAgent(true, config: a.config); return 0
        case "--uninstall-launch-agent":
            try setLaunchAgent(false); return 0
        case "--status":
            return try UpdateLock.withLock {
                let esp = try findEsp(readOnly: true)
                defer { esp.close() }
                print("macos_esp: \(esp.root)")
                let iv = try installedVersionStrict(esp.root)
                print("ota-version.json: \(iv.flatMap { try? JSONSerialization.data(withJSONObject: $0, options: [.sortedKeys]) }.map { String(decoding: $0, as: UTF8.self) } ?? "nil")")
                print("可回退备份: \(hasAnyValidBackupCandidate(esp.root) ? "有" : "无")")
                for (rel, h) in hashesOf(esp.root, WHITELIST + ["EFI/UniXNU/Payloads/scratch-data.img"]).sorted(by: { $0.0 < $1.0 }) {
                    print("  \(rel.padding(toLength: 52, withPad: " ", startingAt: 0)) \(h ?? "None")")
                }
                return 0
            }
        default:
            print(USAGE); return 2
        }
    } catch {
        log("[ERROR] \(error)")
        return 2
    }
}

// ------------------------------------------------------------------ main
@main
struct Main {
    static func main() {
        let argv = Array(CommandLine.arguments.dropFirst()).filter { !$0.hasPrefix("-psn_") }
        var a: CLIArgs
        do { a = try parseCLI(argv) } catch {
            FileHandle.standardError.write(Data("[ERROR] \(error)\n".utf8))
            exit(2)
        }
        if a.mode == nil || a.gui {
            let app = NSApplication.shared
            let delegate = AppDelegate(a)
            app.delegate = delegate
            app.setActivationPolicy(.regular)
            app.run()
            return
        }
        exit(runCLI(a))
    }
}
