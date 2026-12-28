import Foundation
import CryptoKit

// UniXNU Updater - core OTA engine (Swift port of client/unixnu-ota.py, fully compatible)

let CLIENT_VERSION = "1.1.0-gui"
let NS_OTA = "unixnu-ota"
let IDENTITY_OTA = "unixnu-ota"
let ARGS_MAX_BYTES = 995
let SSH_KEYGEN = "/usr/bin/ssh-keygen"

let UNIXNU = "EFI/UniXNU"
let PAYLOADS = "EFI/UniXNU/Payloads"
let TOML = "EFI/UniXNU/unixnu.toml"
let TOML_PREV = "EFI/UniXNU/unixnu.toml.prev"
let PREV_DIR = "EFI/UniXNU/Payloads.prev"
let VERSION_FILE = "EFI/UniXNU/ota-version.json"
let BACKUP_META = "EFI/UniXNU/Payloads.prev/ota-backup.json"
let STATE_FILE = "EFI/UniXNU/ota-state.json"
let PREV_STAGING_DIR = "EFI/UniXNU/Payloads.prev.staging"
let PREV_OLD_DIR = "EFI/UniXNU/Payloads.prev.old"
let TOML_PREV_STAGING = "EFI/UniXNU/unixnu.toml.prev.staging"
let LICENSES = "THIRD_PARTY_LICENSES.txt"

let WHITELIST = [
    "EFI/UniXNU/Payloads/kernel.macho",
    "EFI/UniXNU/Payloads/kernel.macho.adt",
    "EFI/UniXNU/Payloads/kernel.macho.trustcache",
    "EFI/UniXNU/Payloads/kernel.macho.vroot",
    "EFI/UniXNU/Payloads/kernel.macho.crypto-hmac.json",
    "EFI/UniXNU/Payloads/kernel.macho.gpuaddon",
    "EFI/UniXNU/unixnu.toml",
]
let REQUIRED = WHITELIST.filter { !$0.hasSuffix(".gpuaddon") }
let PROTECTED_BASENAMES: Set<String> = ["scratch-data.img", "sharky-boot.cfg"]
let PROTECTED_CHECK = ["EFI/UniXNU/Payloads/scratch-data.img", "sharky-boot.cfg"]

let LICENSES_ESP_REL = "EFI/UniXNU/THIRD_PARTY_LICENSES.txt"
let SHARED_LOCK_DIR = "/tmp/unixnu-ota-lock"
let HOME = NSHomeDirectory()
let STATE_DIR = HOME + "/Library/Application Support/UniXNU-OTA"
let USER_CONFIG = STATE_DIR + "/config.json"
let LOG_PATH = ProcessInfo.processInfo.environment["UNIXNU_OTA_LOG"] ?? (HOME + "/Library/Logs/unixnu-ota.log")
let LAUNCH_LABEL = "com.unixnu.ota"
let LAUNCH_PLIST = HOME + "/Library/LaunchAgents/" + LAUNCH_LABEL + ".plist"

let FM = FileManager.default

let KERNEL_MAX_BYTES: Int64 = 256 * 1024 * 1024

func isValidVersion(_ v: String) -> Bool {
    if v.isEmpty || v != v.trimmingCharacters(in: .whitespacesAndNewlines) { return false }
    if v.lowercased() == "factory" { return false }
    return rx(#"^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}\z"#, v) != nil
}

func strictNonNegInt64(_ val: Any?) -> Int64? {
    guard let num = val as? NSNumber else { return nil }
    if CFGetTypeID(num) == CFBooleanGetTypeID() { return nil }
    if CFNumberIsFloatType(num) { return nil }
    let v = num.int64Value
    if v < 0 { return nil }
    return v
}

func strictNonNegIntField(_ obj: [String: Any], key: String, context: String) throws -> Int64 {
    guard let raw = obj[key] else { return 0 }
    guard let e = strictNonNegInt64(raw) else {
        throw OtaError("\(context).\(key) 必须为 0..9223372036854775807 的整数")
    }
    return e
}

func strictVersionEpoch(_ obj: [String: Any], context: String) throws -> Int64 {
    return try strictNonNegIntField(obj, key: "version_epoch", context: context)
}

func strictTargetEpoch(_ obj: [String: Any], context: String) throws -> Int64 {
    return try strictNonNegIntField(obj, key: "target_epoch", context: context)
}

private func isForbiddenBaseOsScalar(_ v: UInt32) -> Bool {
    if v < 0x20 || (v >= 0x7F && v <= 0x9F) || (v >= 0xD800 && v <= 0xDFFF) { return true }
    if v == 0x061C || v == 0x200B || v == 0x200E || v == 0x200F
        || v == 0x2028 || v == 0x2029 || v == 0xFEFF { return true }
    if (v >= 0x202A && v <= 0x202E) || (v >= 0x2066 && v <= 0x2069) { return true }
    return false
}

func strictBaseOs(_ obj: [String: Any], context: String) throws -> String? {
    guard let raw = obj["base_os"] else { return nil }
    guard let s = raw as? String,
          !s.isEmpty,
          s == s.trimmingCharacters(in: .whitespacesAndNewlines),
          s.unicodeScalars.count <= 64,
          s.unicodeScalars.allSatisfy({ !isForbiddenBaseOsScalar($0.value) }) else {
        throw OtaError("\(context).base_os 必须为 1..64 字符且不含控制字符、不可见格式符或首尾空白的字符串")
    }
    return s
}

func formatDisplayVersion(_ ver: String?, baseOs: String? = nil) -> String {
    guard let v = ver, v != "factory" else { return "出厂版本" }
    if let b = baseOs, !b.isEmpty { return "\(v) · \(b)" }
    return v
}

func formatVersionForMsg(_ epoch: Int64, _ ver: String) -> String {
    epoch > 0 ? "\(ver) (epoch \(epoch))" : ver
}

struct OtaLockBusyError: Error, LocalizedError, CustomStringConvertible {
    let msg: String
    init(_ m: String) { msg = m }
    var description: String { msg }
    var errorDescription: String? { msg }
}

struct OtaError: Error, LocalizedError, CustomStringConvertible {
    let message: String
    init(_ m: String) { message = m }
    var description: String { message }
    var errorDescription: String? { message }
}

// ------------------------------------------------------------------ logging
final class Logger {
    static let shared = Logger()
    var quiet = false
    var secrets: [String] = []
    var sink: ((String) -> Void)?
    let lock = NSLock()

    func redact(_ s: String) -> String {
        var out = s
        for sec in secrets where !sec.isEmpty {
            out = out.replacingOccurrences(of: sec, with: "***redacted***")
        }
        return out
    }

    func log(_ msg: String, quietToStdout: Bool = false) {
        let m = redact(msg)
        lock.lock(); defer { lock.unlock() }
        if !quiet && !quietToStdout {
            print(m)
            fflush(stdout)
        }
        let df = DateFormatter()
        df.dateFormat = "yyyy-MM-dd HH:mm:ss"
        let line = "[\(df.string(from: Date()))] [app] \(m)\n"
        let dir = (LOG_PATH as NSString).deletingLastPathComponent
        try? FM.createDirectory(atPath: dir, withIntermediateDirectories: true)
        if let h = FileHandle(forWritingAtPath: LOG_PATH) {
            h.seekToEndOfFile()
            h.write(line.data(using: .utf8)!)
            try? h.close()
        } else {
            try? line.write(toFile: LOG_PATH, atomically: true, encoding: .utf8)
        }
        if let s = sink {
            let ui = m
            DispatchQueue.main.async { s(ui) }
        }
    }
}

func log(_ m: String, quiet: Bool = false) { Logger.shared.log(m, quietToStdout: quiet) }

// ------------------------------------------------------------------ progress
enum ProgressPhase { case download, verify, write, other }

protocol ProgressReporter: AnyObject {
    func phase(_ p: ProgressPhase, _ text: String)
    func download(received: Int64, total: Int64, speed: Double)
}

final class ConsoleProgress: ProgressReporter {
    func phase(_ p: ProgressPhase, _ text: String) {}
    func download(received: Int64, total: Int64, speed: Double) {}
}

// ------------------------------------------------------------------ hashing / fs helpers
func sha256File(_ path: String) -> String? {
    guard let h = FileHandle(forReadingAtPath: path) else { return nil }
    defer { try? h.close() }
    var hasher = SHA256()
    do {
        while let chunk = try h.read(upToCount: 1 << 20), !chunk.isEmpty {
            hasher.update(data: chunk)
        }
    } catch { return nil }
    return hasher.finalize().map { String(format: "%02x", $0) }.joined()
}

func sha256Data(_ d: Data) -> String {
    SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined()
}

func isRegularFile(_ p: String) -> Bool {
    var st = stat()
    if lstat(p, &st) != 0 { return false }
    return (st.st_mode & S_IFMT) == S_IFREG
}

func regularSize(_ path: String) throws -> Int64? {
    var st = stat()
    if lstat(path, &st) != 0 {
        if errno == ENOENT { return nil }
        throw OtaError("无法读取文件属性 \(path) (\(String(cString: strerror(errno))))")
    }
    guard (st.st_mode & S_IFMT) == S_IFREG, st.st_size >= 0 else { throw OtaError("不是普通文件 \(path)") }
    return st.st_size
}

func fileSize(_ p: String) -> Int64 {
    var st = stat()
    if lstat(p, &st) != 0 { return -1 }
    return Int64(st.st_size)
}

struct ProcResult { var code: Int32; var out: Data; var err: Data
    var outStr: String { String(decoding: out, as: UTF8.self) }
    var errStr: String { String(decoding: err, as: UTF8.self) }
}

@discardableResult
func runProc(_ exe: String, _ args: [String], stdin: Data? = nil, timeout: Double = 600) -> ProcResult {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: exe)
    p.arguments = args
    let o = Pipe(), e = Pipe()
    p.standardOutput = o
    p.standardError = e
    let inp = Pipe()
    if stdin != nil { p.standardInput = inp }
    let sem = DispatchSemaphore(value: 0)
    p.terminationHandler = { _ in sem.signal() }
    do { try p.run() } catch {
        return ProcResult(code: -1, out: Data(), err: Data("\(error)".utf8))
    }
    if let s = stdin {
        DispatchQueue.global().async {
            try? inp.fileHandleForWriting.write(contentsOf: s)
            try? inp.fileHandleForWriting.close()
        }
    }
    let dataLock = NSLock()
    var outData = Data(), errData = Data()
    let g = DispatchGroup()
    g.enter(); DispatchQueue.global().async {
        let d = o.fileHandleForReading.readDataToEndOfFile()
        dataLock.lock(); outData = d; dataLock.unlock()
        g.leave()
    }
    g.enter(); DispatchQueue.global().async {
        let d = e.fileHandleForReading.readDataToEndOfFile()
        dataLock.lock(); errData = d; dataLock.unlock()
        g.leave()
    }
    let waitRes = sem.wait(timeout: .now() + max(1.0, timeout))
    if waitRes == .timedOut {
        if p.isRunning { p.terminate() }
        if sem.wait(timeout: .now() + 2.0) == .timedOut, p.isRunning {
            kill(p.processIdentifier, SIGKILL)
            _ = sem.wait(timeout: .now() + 2.0)
        }
        if g.wait(timeout: .now() + 2.0) == .timedOut {
            try? o.fileHandleForReading.close()
            try? e.fileHandleForReading.close()
        }
        dataLock.lock(); let od = outData; dataLock.unlock()
        return ProcResult(code: -124, out: od, err: Data("命令执行超时".utf8))
    }
    if g.wait(timeout: .now() + 5.0) == .timedOut {
        try? o.fileHandleForReading.close()
        try? e.fileHandleForReading.close()
        dataLock.lock(); let od = outData; dataLock.unlock()
        return ProcResult(code: -2, out: od, err: Data("子进程输出管道读取超时".utf8))
    }
    dataLock.lock(); let od = outData; let ed = errData; dataLock.unlock()
    return ProcResult(code: p.terminationStatus, out: od, err: ed)
}

func readJSON(_ path: String) -> Any? {
    guard let d = FM.contents(atPath: path) else { return nil }
    return try? JSONSerialization.jsonObject(with: d, options: [])
}

func readJSONDict(_ path: String) -> [String: Any]? { readJSON(path) as? [String: Any] }

func jsonData(_ obj: Any) throws -> Data {
    var d = try JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
    d.append(0x0a)
    return d
}

func fsyncDir(_ path: String) throws {
    let fd = open(path, O_RDONLY)
    if fd < 0 { throw OtaError("无法打开目录同步: \(path) (\(String(cString: strerror(errno))))") }
    let rc = fsync(fd)
    let err = errno
    let closeRc = close(fd)
    let closeErr = errno
    if rc != 0 {
        if err == EINVAL || err == ENOTSUP {
            log("[!] 目录 \(path) 文件系统不支持目录 fsync（errno=\(err)），回退到全局 sync")
            try doSync()
        } else {
            throw OtaError("目录同步失败: \(path) (\(String(cString: strerror(err))))")
        }
    }
    if closeRc != 0 {
        throw OtaError("关闭目录描述符失败: \(path) (\(String(cString: strerror(closeErr))))")
    }
}

func writeDataAtomic(_ data: Data, to path: String, mode: mode_t = 0o644) throws {
    let tmp = path + ".ota-tmp"
    let fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, mode)
    if fd < 0 { throw OtaError("无法写入临时文件: \(tmp) (\(String(cString: strerror(errno))))") }
    if fchmod(fd, mode) != 0 {
        let ce = errno
        close(fd); unlink(tmp)
        throw OtaError("无法设置临时文件权限: \(tmp) (\(String(cString: strerror(ce))))")
    }
    let ok: Bool = data.withUnsafeBytes { buf in
        var off = 0
        while off < buf.count {
            let n = write(fd, buf.baseAddress! + off, buf.count - off)
            if n <= 0 { return false }
            off += n
        }
        return true
    }
    let syncRc = ok ? fsync(fd) : -1
    let syncErr = errno
    let closeRc = close(fd)
    if !ok { unlink(tmp); throw OtaError("写入失败: \(tmp)") }
    if syncRc != 0 { unlink(tmp); throw OtaError("文件同步失败: \(tmp) (\(String(cString: strerror(syncErr))))") }
    if closeRc != 0 { unlink(tmp); throw OtaError("关闭文件失败: \(tmp)") }
    if rename(tmp, path) != 0 { unlink(tmp); throw OtaError("替换文件失败: \(path)") }
    try fsyncDir((path as NSString).deletingLastPathComponent)
}

func writeJSONAtomic(_ path: String, _ obj: Any, mode: mode_t = 0o644) throws {
    try writeDataAtomic(try jsonData(obj), to: path, mode: mode)
}

func copyFsync(_ src: String, _ dst: String) throws {
    let dir = (dst as NSString).deletingLastPathComponent
    try FM.createDirectory(atPath: dir, withIntermediateDirectories: true)
    let tmp = dst + ".ota-tmp"
    guard let fi = FileHandle(forReadingAtPath: src) else { throw OtaError("无法读取: \(src)") }
    defer { try? fi.close() }
    let fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0o644)
    if fd < 0 { throw OtaError("无法创建临时文件: \(tmp) (\(String(cString: strerror(errno))))") }
    var failed = false
    while true {
        let chunk = fi.readData(ofLength: 1 << 20)
        if chunk.isEmpty { break }
        chunk.withUnsafeBytes { buf in
            var off = 0
            while off < buf.count {
                let n = write(fd, buf.baseAddress! + off, buf.count - off)
                if n <= 0 { failed = true; return }
                off += n
            }
        }
        if failed { break }
    }
    let syncRc = failed ? -1 : fsync(fd)
    let syncErr = errno
    let closeRc = close(fd)
    if failed { unlink(tmp); throw OtaError("写入失败: \(tmp)") }
    if syncRc != 0 { unlink(tmp); throw OtaError("文件同步失败: \(tmp) (\(String(cString: strerror(syncErr))))") }
    if closeRc != 0 { unlink(tmp); throw OtaError("关闭文件失败: \(tmp)") }
    if rename(tmp, dst) != 0 { unlink(tmp); throw OtaError("替换文件失败: \(dst)") }
    try fsyncDir(dir)
}

func doSync() throws {
    let r = runProc("/bin/sync", [], timeout: 60)
    if r.code != 0 { throw OtaError("/bin/sync 执行失败（退出码 \(r.code)）") }
}

func hashesOf(_ root: String, _ rels: [String]) -> [String: String?] {
    var out: [String: String?] = [:]
    for rel in rels {
        let p = (root as NSString).appendingPathComponent(rel)
        out[rel] = isRegularFile(p) ? sha256File(p) : nil
    }
    return out
}

func nowISO() -> String {
    let f = ISO8601DateFormatter()
    f.formatOptions = [.withInternetDateTime]
    f.timeZone = TimeZone.current
    return f.string(from: Date())
}

func makeTempDir(_ prefix: String) throws -> String {
    let base = NSTemporaryDirectory() + prefix + UUID().uuidString
    try FM.createDirectory(atPath: base, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    return base
}

// ------------------------------------------------------------------ config
final class OTAConfig {
    var dict: [String: Any] = [:]
    var path: String = ""
    var configDir: String = ""
    var publicKeyPath: String = ""
    var envAuthToken: String = ""

    var channel: String { (dict["channel"] as? String) ?? "stable" }
    var githubRepo: String { ((dict["github_repo"] as? String) ?? "").trimmingCharacters(in: .whitespaces) }
    var mirrors: [String] { (dict["mirrors"] as? [Any])?.compactMap { $0 as? String } ?? [] }
    var manifestURLs: [String] { (dict["manifest_urls"] as? [Any])?.compactMap { $0 as? String } ?? [] }
    var baseURL: String { (dict["base_url"] as? String) ?? "" }
    var configAuthToken: String { (dict["auth_token"] as? String) ?? "" }
    var authToken: String { !envAuthToken.isEmpty ? envAuthToken : configAuthToken }
    var authHostsValid: Bool {
        guard let raw = dict["auth_hosts"] else { return true }
        if raw is NSNull { return false }
        guard let arr = raw as? [Any] else { return false }
        return arr.allSatisfy { $0 is String }
    }
    var authHosts: [String] {
        guard authHostsValid, let arr = dict["auth_hosts"] as? [Any] else { return [] }
        return arr.compactMap { $0 as? String }
    }
    var timeout: Double { (dict["timeout_seconds"] as? NSNumber)?.doubleValue ?? 30 }
}

func bundledResource(_ name: String) -> String? {
    if let r = Bundle.main.resourcePath {
        let p = r + "/" + name
        if FM.fileExists(atPath: p) { return p }
    }
    // dev fallback: executable dir
    let exeDir = (Bundle.main.executablePath as NSString?)?.deletingLastPathComponent ?? "."
    for c in [exeDir + "/" + name, exeDir + "/../Resources/" + name] where FM.fileExists(atPath: c) {
        return (c as NSString).standardizingPath
    }
    return nil
}

let DEFAULT_CONFIG: [String: Any] = [
    "channel": "stable",
    "manifest_urls": [String](),
    "github_repo": "zus12873/unixnu-huanmeng",
    "mirrors": ["https://gh-proxy.com/", "https://ghfast.top/"],
    "base_url": "",
    "auth_token": "",
    "auth_hosts": [String](),
    "public_key": "ota_ed25519.pub",
    "timeout_seconds": 30,
    "notify": true,
]

/// explicit --config > ~/Library/Application Support/UniXNU-OTA/config.json > bundled Resources/config.json
func loadConfig(_ explicit: String?) throws -> OTAConfig {
    let cfg = OTAConfig()
    cfg.dict = DEFAULT_CONFIG
    var chosen: String? = nil
    if let e = explicit {
        guard FM.fileExists(atPath: e) else { throw OtaError("找不到配置文件: \(e)") }
        chosen = e
    } else if FM.fileExists(atPath: USER_CONFIG) {
        chosen = USER_CONFIG
    } else {
        chosen = bundledResource("config.json")
    }
    if let c = chosen {
        guard let d = FM.contents(atPath: c) else { throw OtaError("无法读取配置文件: \(c)") }
        guard let obj = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any] else {
            throw OtaError("配置文件不是有效 JSON: \(c)")
        }
        for (k, v) in obj { cfg.dict[k] = v }
        cfg.path = c
        cfg.configDir = (c as NSString).deletingLastPathComponent
    } else {
        cfg.configDir = STATE_DIR
    }
    let envTok1 = ProcessInfo.processInfo.environment["UNIXNU_OTA_TOKEN"] ?? ""
    let envTok2 = ProcessInfo.processInfo.environment["UNIXNU_OTA_AUTH_TOKEN"] ?? ""
    if !envTok1.isEmpty {
        cfg.envAuthToken = envTok1
    } else if !envTok2.isEmpty {
        cfg.envAuthToken = envTok2
    }
    for tok in [envTok1, envTok2, cfg.configAuthToken] where !tok.isEmpty {
        if !Logger.shared.secrets.contains(tok) { Logger.shared.secrets.append(tok) }
    }
    var pk = (cfg.dict["public_key"] as? String) ?? "ota_ed25519.pub"
    if pk.isEmpty { pk = "ota_ed25519.pub" }
    if !pk.hasPrefix("/") { pk = cfg.configDir + "/" + pk }
    if !FM.fileExists(atPath: pk), let b = bundledResource("ota_ed25519.pub") { pk = b }
    cfg.publicKeyPath = pk
    return cfg
}

func redactedConfig(_ cfg: OTAConfig) -> [String: Any] {
    var s = cfg.dict.filter { !$0.0.hasPrefix("_") }
    if let t = s["auth_token"] as? String, !t.isEmpty { s["auth_token"] = "***redacted***" }
    s["_config_path"] = cfg.path
    return s
}

// ------------------------------------------------------------------ URL candidates
func trimSlash(_ s: String) -> String {
    var x = s
    while x.hasSuffix("/") { x.removeLast() }
    return x
}

func manifestURLCandidates(_ cfg: OTAConfig) -> [String] {
    var urls: [String] = cfg.manifestURLs
    let repo = cfg.githubRepo
    if !repo.isEmpty {
        let base = "https://github.com/\(repo)/releases/latest/download/"
        for m in cfg.mirrors {
            urls.append(trimSlash(m) + "/" + base + "manifest.json")
            urls.append(trimSlash(m) + "/" + base + "manifest.json.sig")
        }
        urls.append(base + "manifest.json")
    }
    if !cfg.baseURL.isEmpty { urls.append(trimSlash(cfg.baseURL) + "/manifest.json") }
    var out: [String] = []
    for u in urls where !out.contains(u) { out.append(u) }
    return out
}

func tarballURLCandidates(_ cfg: OTAConfig, _ manifest: [String: Any]) -> [String] {
    var urls = (manifest["download_urls"] as? [Any])?.compactMap { $0 as? String } ?? []
    let fname = ((manifest["tarball"] as? [String: Any])?["filename"] as? String) ?? ""
    if !cfg.baseURL.isEmpty { urls.append(trimSlash(cfg.baseURL) + "/" + fname) }
    var extra: [String] = []
    for u in urls where u.hasPrefix("https://github.com/") {
        for m in cfg.mirrors {
            let mu = trimSlash(m) + "/" + u
            if !urls.contains(mu) && !extra.contains(mu) { extra.append(mu) }
        }
    }
    urls = extra + urls
    var out: [String] = []
    for u in urls where !out.contains(u) { out.append(u) }
    return out
}

// ------------------------------------------------------------------ network
final class Downloader: NSObject, URLSessionDataDelegate {
    let cfg: OTAConfig
    let reporter: ProgressReporter?
    let maxBytes: Int?
    var data = Data()
    var expected: Int64 = -1
    var error: Error?
    var status = 0
    var tooBig = false
    let sem = DispatchSemaphore(value: 0)
    var start = Date()
    var lastReport = Date.distantPast

    init(cfg: OTAConfig, reporter: ProgressReporter?, maxBytes: Int?) {
        self.cfg = cfg; self.reporter = reporter; self.maxBytes = maxBytes
    }

    static let loopbackHosts: Set<String> = ["127.0.0.1", "localhost", "::1"]

    static func normHost(_ h: String) -> String {
        var s = h.lowercased()
        while s.hasSuffix(".") { s.removeLast() }
        return s
    }

    static func parseOrigin(_ url: URL) -> (String, String, Int)? {
        if url.user != nil || url.password != nil { return nil }
        guard let scheme = url.scheme?.lowercased(), let rawHost = url.host, !scheme.isEmpty, !rawHost.isEmpty else {
            return nil
        }
        let host = normHost(rawHost)
        if host.isEmpty { return nil }
        let port = url.port ?? (scheme == "https" ? 443 : (scheme == "http" ? 80 : -1))
        if port < 0 { return nil }
        return (scheme, host, port)
    }

    func shouldSendAuth(_ url: URL) -> Bool {
        if cfg.authToken.isEmpty { return false }
        if !cfg.authHostsValid { return false }
        guard let origin = Downloader.parseOrigin(url) else { return false }
        let (scheme, host, port) = origin
        if scheme != "https" && !(scheme == "http" && Downloader.loopbackHosts.contains(host)) {
            return false
        }
        let baseStr = cfg.baseURL.trimmingCharacters(in: .whitespacesAndNewlines)
        if cfg.authHosts.isEmpty, !baseStr.isEmpty, let baseURL = URL(string: baseStr), let baseOrigin = Downloader.parseOrigin(baseURL) {
            if origin == baseOrigin { return true }
        }
        for raw in cfg.authHosts {
            let entry = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if entry.isEmpty { continue }
            if entry.contains("://") {
                if let eu = URL(string: entry), let eo = Downloader.parseOrigin(eu), origin == eo { return true }
            } else if entry.contains(":") && !entry.hasPrefix("[") {
                let parts = entry.split(separator: ":", maxSplits: 1)
                if parts.count == 2, let ep = Int(parts[1]), host == Downloader.normHost(String(parts[0])) && port == ep {
                    return true
                }
            } else {
                // Bare hostname restricts to standard HTTPS port 443 only
                if scheme == "https" && host == Downloader.normHost(entry) && port == 443 { return true }
            }
        }
        return false
    }

    func get(_ urlStr: String) throws -> Data {
        if urlStr.hasPrefix("file://") {
            guard let u = URL(string: urlStr) else { throw OtaError("无效 file URL: \(urlStr)") }
            let p = u.path.removingPercentEncoding ?? u.path
            guard let d = FM.contents(atPath: p) else { throw OtaError("文件不存在: \(p)") }
            if let mb = maxBytes, d.count > mb + 1 { throw OtaError("下载内容超过预期大小: \(urlStr)") }
            return d
        }
        guard let url = URL(string: urlStr) else { throw OtaError("无效 URL: \(urlStr)") }
        if url.user != nil || url.password != nil {
            throw OtaError("拒绝包含 userinfo 凭据的 URL: \(urlStr)")
        }
        var req = URLRequest(url: url)
        req.setValue("unixnu-ota/\(CLIENT_VERSION)", forHTTPHeaderField: "User-Agent")
        req.timeoutInterval = cfg.timeout
        if shouldSendAuth(url) { req.setValue("Bearer " + cfg.authToken, forHTTPHeaderField: "Authorization") }
        let sc = URLSessionConfiguration.ephemeral
        sc.timeoutIntervalForRequest = cfg.timeout
        sc.timeoutIntervalForResource = max(cfg.timeout * 40, 1200)
        sc.requestCachePolicy = .reloadIgnoringLocalCacheData
        let session = URLSession(configuration: sc, delegate: self, delegateQueue: nil)
        start = Date()
        session.dataTask(with: req).resume()
        sem.wait()
        session.finishTasksAndInvalidate()
        if tooBig { throw OtaError("下载内容超过预期大小: \(urlStr)") }
        if let e = error { throw OtaError(e.localizedDescription) }
        if status < 200 || status >= 300 { throw OtaError("HTTP \(status)") }
        return data
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        if let h = response as? HTTPURLResponse { status = h.statusCode }
        expected = response.expectedContentLength
        if let mb = maxBytes, expected > Int64(mb) + 1 { tooBig = true; completionHandler(.cancel); return }
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive chunk: Data) {
        data.append(chunk)
        if let mb = maxBytes, data.count > mb + 1 { tooBig = true; dataTask.cancel(); return }
        let now = Date()
        if now.timeIntervalSince(lastReport) > 0.15 {
            lastReport = now
            let el = now.timeIntervalSince(start)
            reporter?.download(received: Int64(data.count), total: expected, speed: el > 0 ? Double(data.count) / el : 0)
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError e: Error?) {
        if let e = e, error == nil { error = e }
        let el = Date().timeIntervalSince(start)
        reporter?.download(received: Int64(data.count), total: expected > 0 ? expected : Int64(data.count), speed: el > 0 ? Double(data.count) / el : 0)
        sem.signal()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        var r = request
        // never forward the bearer token to a host that is not allowed
        if let u = r.url, shouldSendAuth(u) {
            r.setValue("Bearer " + cfg.authToken, forHTTPHeaderField: "Authorization")
        } else {
            r.setValue(nil, forHTTPHeaderField: "Authorization")
        }
        completionHandler(r)
    }
}

func httpGet(_ url: String, _ cfg: OTAConfig, maxBytes: Int? = nil, reporter: ProgressReporter? = nil) throws -> Data {
    try Downloader(cfg: cfg, reporter: reporter, maxBytes: maxBytes).get(url)
}


// ------------------------------------------------------------------ cross-process update mutex (flock)
@_silgen_name("flock") private func c_flock(_ fd: Int32, _ operation: Int32) -> Int32

final class UpdateLock {
    private static let gate = NSLock()
    private static var depth = 0
    private static var heldFd: Int32 = -1
    private static var ownerThread: pthread_t? = nil

    private static func lockPath() throws -> String {
        if mkdir(SHARED_LOCK_DIR, 0o755) != 0 && errno != EEXIST { throw OtaError("无法初始化共享更新锁目录") }
        var st = stat()
        guard lstat(SHARED_LOCK_DIR, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else {
            throw OtaError("共享更新锁目录非法")
        }
        if st.st_uid == geteuid() && chmod(SHARED_LOCK_DIR, 0o755) != 0 { throw OtaError("无法初始化共享更新锁目录权限") }
        guard lstat(SHARED_LOCK_DIR, &st) == 0, st.st_mode & 0o022 == 0 else { throw OtaError("共享更新锁目录权限不安全") }
        return SHARED_LOCK_DIR + "/ota.lock"
    }

    static func withLock<T>(_ body: () throws -> T) throws -> T {
        let acquired = try acquireReentrant()
        defer { if acquired { releaseReentrant() } }
        return try body()
    }

    private static func acquireReentrant() throws -> Bool {
        let me = pthread_self()
        gate.lock()
        defer { gate.unlock() }
        if depth > 0 {
            if let owner = ownerThread, pthread_equal(owner, me) != 0 {
                depth += 1
                return true
            }
            throw OtaLockBusyError("另一个 UniXNU OTA 更新或回退任务正在运行，请等待其完成后重试。")
        }
        let path = try lockPath()
        let isShared = (path as NSString).deletingLastPathComponent == SHARED_LOCK_DIR
        let flags = O_RDWR | O_NOFOLLOW | O_NONBLOCK
        var f = Darwin.open(path, flags | O_CREAT | O_EXCL, isShared ? 0o666 : 0o600)
        if f < 0 && errno == EEXIST { f = Darwin.open(path, flags) }
        if f < 0 { throw OtaError("无法打开更新锁文件: \(path) (\(String(cString: strerror(errno))))") }
        defer { if heldFd != f { Darwin.close(f) } }
        var st = stat(), named = stat()
        guard fstat(f, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_nlink == 1 else { throw OtaError("更新锁文件非法") }
        if isShared {
            if st.st_uid == geteuid() && fchmod(f, 0o666) != 0 { throw OtaError("共享更新锁文件权限不足") }
            guard fstat(f, &st) == 0, st.st_mode & 0o666 == 0o666 else { throw OtaError("共享更新锁文件权限不足") }
        }
        if c_flock(f, LOCK_EX | LOCK_NB) != 0 {
            if errno != EWOULDBLOCK { throw OtaError("无法取得更新锁") }
            throw OtaLockBusyError("另一个 UniXNU OTA 更新或回退任务正在运行，请等待其完成后重试。")
        }
        guard lstat(path, &named) == 0, st.st_ino == named.st_ino, st.st_dev == named.st_dev else {
            throw OtaError("更新锁文件已改变")
        }
        heldFd = f
        ownerThread = me
        depth = 1
        return true
    }

    private static func releaseReentrant() {
        gate.lock()
        defer { gate.unlock() }
        depth -= 1
        if depth <= 0 {
            depth = 0
            ownerThread = nil
            if heldFd >= 0 {
                _ = c_flock(heldFd, LOCK_UN)
                Darwin.close(heldFd)
                heldFd = -1
            }
        }
    }
}
