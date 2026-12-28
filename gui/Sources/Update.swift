import Foundation
import CryptoKit

struct CheckResult {
    var version: String
    var versionEpoch: Int64
    var baseOs: String?
    var channel: String
    var publishedAt: String
    var mode: String
    var notes: String
    var sourceURL: String
    var installed: String?
    var installedEpoch: Int64
    var installedBaseOs: String?
    var espRoot: String?
    var espFreeBytes: Int64?
    var recoveryPending: Bool
    var updateAvailable: Bool
    var vrootCompatible: Bool?
    var hasBackup: Bool
    var manifest: [String: Any]
    var modifiedConfig: Bool = false
    var modifiedConfigTomlSha: String? = nil
}

struct ModifiedConfigError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

struct UpdateOptions {
    var dryRun = false
    var force = false
    var forceVroot = false
    var allowModifiedConfig = false
    var confirmedVersion: String?
    var confirmedManifest: String?
    var confirmedModifiedTomlSha: String?
}

enum UpdateOutcome {
    case upToDate(String)
    case dryRunOK(String)
    case installed(String)
    case skippedChannel(String, String)
}

private let VROOT = "EFI/UniXNU/Payloads/kernel.macho.vroot"
private let GPUADDON = "EFI/UniXNU/Payloads/kernel.macho.gpuaddon"

private func isHex64(_ s: String) -> Bool {
    return s.utf8.count == 64 && rx("^[0-9a-f]{64}$", s) != nil
}

private func espFreeBytes(_ root: String) -> Int64 {
    if let attrs = try? FM.attributesOfFileSystem(forPath: root),
       let n = attrs[.systemFreeSize] as? NSNumber {
        return n.int64Value
    }
    return 0
}

private func downloadTarball(_ cfg: OTAConfig, _ manifest: [String: Any], reporter: ProgressReporter?) throws -> (Data, String) {
    guard let tb = manifest["tarball"] as? [String: Any],
          let wantSha = tb["sha256"] as? String else {
        throw OtaError("manifest.tarball 缺少 sha256")
    }
    let maxCap: Int64 = 512 * 1024 * 1024
    guard let wantSize64 = strictNonNegInt64(tb["size"]), wantSize64 > 0, wantSize64 <= maxCap else {
        throw OtaError("manifest.tarball.size 非法或超过 512 MiB 上限")
    }
    let wantSize: Int? = Int(wantSize64)
    let maxBytes = Int(min(maxCap, wantSize64 <= Int64.max - 1024 * 1024 ? wantSize64 + 1024 * 1024 : maxCap))
    let urls = tarballURLCandidates(cfg, manifest)
    if urls.isEmpty { throw OtaError("未配置任何 OTA 包下载地址") }
    var lastErr: Error = OtaError("下载失败")
    for u in urls {
        do {
            reporter?.phase(.download, "正在下载更新包…")
            let data = try httpGet(u, cfg, maxBytes: maxBytes, reporter: reporter)
            if let ws = wantSize, data.count != ws {
                throw OtaError("下载大小不匹配: 期望 \(ws) 实际 \(data.count)")
            }
            let gotSha = sha256Data(data)
            if gotSha != wantSha {
                throw OtaError("下载文件 SHA-256 校验失败: 期望 \(wantSha.prefix(12)) 实际 \(gotSha.prefix(12))")
            }
            return (data, u)
        } catch {
            lastErr = error
            log("[!] 下载源 \(u) 失败: \(error)")
        }
    }
    throw OtaError("所有 OTA 包下载源均失败，最后错误: \(lastErr)")
}

private func extractAndVerify(_ tarBytes: Data, _ manifest: [String: Any], _ work: String) throws -> [String: String] {
    let tarPath = join(work, "payload.tar.gz")
    try tarBytes.write(to: URL(fileURLWithPath: tarPath))

    guard let filesMeta = manifest["files"] as? [String: Record] else { throw OtaError("manifest.files 格式非法") }
    let allowedSet = Set(WHITELIST + [LICENSES])
    let extDir = join(work, "extracted")
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/gzip")
    process.arguments = ["-dc", tarPath]
    let pipe = Pipe()
    process.standardOutput = pipe
    process.standardError = FileHandle.nullDevice
    try process.run()
    let input = pipe.fileHandleForReading
    defer {
        try? input.close()
        if process.isRunning { process.terminate() }
        process.waitUntilExit()
    }

    // Count all expanded bytes, including headers and padding. Only the
    // publisher's short, regular USTAR entries are supported.
    var remaining = 512 << 20
    func take(_ count: Int, exact: Bool = true) throws -> Data {
        var data = Data()
        while data.count < count {
            guard let block = try input.read(upToCount: min(count - data.count, remaining + 1)), !block.isEmpty else {
                if exact { throw OtaError("OTA 归档截断") }
                break
            }
            remaining -= block.count
            guard remaining >= 0 else { throw OtaError("OTA 归档展开后超过 512 MiB 上限") }
            data.append(block)
        }
        return data
    }
    func octal(_ bytes: ArraySlice<UInt8>) throws -> Int {
        let str = String(decoding: bytes, as: UTF8.self).trimmingCharacters(in: CharacterSet(charactersIn: " \0"))
        guard str.utf8.allSatisfy({ (48...55).contains($0) }), let n = Int(str, radix: 8) else {
            throw OtaError("OTA 归档字段非法")
        }
        return n
    }
    var seen = Set<String>()
    while true {
        var header = [UInt8](try take(512))
        if header.allSatisfy({ $0 == 0 }) {
            guard try take(512).allSatisfy({ $0 == 0 }) else { throw OtaError("OTA 归档结束标记非法") }
            while true {
                let tail = try take(65536, exact: false)
                if tail.isEmpty { break }
                guard tail.allSatisfy({ $0 == 0 }) else { throw OtaError("OTA 归档尾部存在多余数据") }
            }
            break
        }
        guard [0, 48].contains(header[156]), header[345..<500].allSatisfy({ $0 == 0 }),
              header[257..<263].elementsEqual("ustar\0".utf8) else {
            throw OtaError("OTA 仅支持普通 USTAR 文件，不支持 PAX 或其他扩展")
        }
        let check = try octal(header[148..<156])
        header.replaceSubrange(148..<156, with: repeatElement(32, count: 8))
        guard header.reduce(0, { $0 + Int($1) }) == check else { throw OtaError("OTA 归档头校验失败") }
        var bytes = header[0..<100]
        while bytes.last == 0 { bytes = bytes.dropLast() }
        guard let name = String(bytes: bytes, encoding: .ascii), allowedSet.contains(name),
              let info = filesMeta[name], seen.insert(name).inserted else { throw OtaError("OTA 包文件非法或重复") }
        let size = try octal(header[124..<136])
        guard size <= remaining, strictNonNegInt64(info["size"]) == Int64(size) else {
            throw OtaError("文件 \(name) 大小与 manifest 不符或超过上限")
        }
        let dst = join(extDir, name)
        try FM.createDirectory(atPath: (dst as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
        guard FM.createFile(atPath: dst, contents: nil), let handle = FileHandle(forWritingAtPath: dst) else {
            throw OtaError("无法创建解压文件 \(name)")
        }
        defer { try? handle.close() }
        var left = size
        while left > 0 {
            let block = try take(min(left, 65536))
            try handle.write(contentsOf: block)
            left -= block.count
        }
        _ = try take((512 - size % 512) % 512)
    }
    process.waitUntilExit()
    guard process.terminationStatus == 0 else { throw OtaError("无法解压校验更新包 tar 流") }
    for (name, _) in filesMeta where !seen.contains(name) { throw OtaError("OTA 包缺少 manifest 列出的文件: \(name)") }

    var out: [String: String] = [:]
    for (rel, meta) in filesMeta {
        guard allowedSet.contains(rel) else {
            throw OtaError("manifest.files 包含白名单外文件: \(rel)")
        }
        let p = join(extDir, rel)
        guard isRegularFile(p) else {
            throw OtaError("解压后缺少普通文件: \(rel)")
        }
        let sz = fileSize(p)
        guard let expSize = strictNonNegInt64(meta["size"]) else {
            throw OtaError("manifest.files[\(rel)] 缺少合法非负整数 size 字段")
        }
        if expSize != sz {
            throw OtaError("包内文件大小与 manifest 不符: \(rel)")
        }
        guard let want = meta["sha256"] as? String, isHex64(want) else {
            throw OtaError("manifest.files[\(rel)] 缺少合法 sha256")
        }
        guard let got = sha256File(p), got == want else {
            throw OtaError("包内文件 SHA-256 不匹配: \(rel)")
        }
        if REQUIRED.contains(rel) {
            if sz == 0 { throw OtaError("OTA 包必需核心文件为空（0 字节，EFI 将拒绝启动）: \(rel)") }
            if rel.hasSuffix("kernel.macho") {
                if let kerr = validateKernelMacho(p) { throw OtaError("OTA 包内核校验失败: \(kerr)") }
            }
            if rel.hasSuffix(".trustcache") {
                if let tcerr = validateTrustCache(p) { throw OtaError("OTA 包 trustcache 校验失败: \(tcerr)") }
            }
            if rel.hasSuffix(".adt") && sz > ADT_MAX_BYTES {
                throw OtaError("OTA 包 kernel.macho.adt 超过 EFI 16 MiB 上限")
            }
        }
        out[rel] = p
    }
    if let vp = out["EFI/UniXNU/Payloads/kernel.macho.vroot"], let verr = validateVrootFile(vp) {
        throw OtaError("OTA 包 vroot 校验失败: \(verr)")
    }
    if let ap = out["EFI/UniXNU/Payloads/kernel.macho.adt"] {
        let ar = parseAdtSlots(ap)
        if let ae = ar.error { throw OtaError("OTA 包 ADT 校验失败: \(ae)") }
        if !ar.slots.trustCache || !ar.slots.rootPolicies {
            throw OtaError("OTA 包 kernel.macho.adt 缺少 TrustCache 或 RootPolicies 槽位（EFI 将拒绝启动）")
        }
    }

    guard let tomlPath = out[TOML],
          let tomlData = try? Data(contentsOf: URL(fileURLWithPath: tomlPath)) else {
        throw OtaError("更新包缺少 unixnu.toml")
    }
    let tomlErrs = validateUnixnuToml(tomlData)
    if !tomlErrs.isEmpty {
        throw OtaError("OTA 包中的 unixnu.toml 校验失败：\n  - " + tomlErrs.joined(separator: "\n  - "))
    }
    if let ap = out["EFI/UniXNU/Payloads/kernel.macho.adt"],
       let rdErr = validateInitrdWithAdt(adtPath: ap, hasInitrd: defaultEntryHasInitrd(tomlData)) {
        throw OtaError("OTA 包 initrd/ADT 校验失败: \(rdErr)")
    }
    return out
}

private let VALID_STATE_PHASES: Set<String> = ["backing_up", "writing", "rolling_back", "complete", "rolled_back", "rolled_back_factory"]

private func precheckTargetPaths(_ espRoot: String) throws {
    let targets = managed + [VERSION_FILE, STATE_FILE, TOML_PREV, TOML_PREV_STAGING, BACKUP_META]
    for rel in targets + targets.map({ $0 + ".ota-tmp" }) {
        let p = join(espRoot, rel)
        var st = stat()
        if lstat(p, &st) != 0 {
            if errno == ENOENT { continue }
            throw OtaError("无法检查目标路径 \(rel)（\(String(cString: strerror(errno)))），已中止更新。")
        }
        if (st.st_mode & S_IFMT) != S_IFREG {
            throw OtaError("目标路径 \(rel) 不是普通文件（可能是目录或符号链接），为防止半更新与回退失败已拒绝操作。")
        }
    }
}

private func validateEntries(_ data: Data, kernelPath: String, adtPath: String, tcPath: String,
                             vrootPath: String, gpuPath: String?, espRoot: String) throws {
    for rd in try normalInitrds(data) {
        let path: String? = rd.isEmpty ? nil : rd
        if let err = validateInitrdWithAdt(adtPath: adtPath, hasInitrd: path != nil, initrdRel: path, rootDir: espRoot) {
            throw OtaError("initrd / ADT 校验失败: " + err)
        }
        if let err = validateBootSetLayout(kernelPath: kernelPath, adtPath: adtPath, tcPath: tcPath,
                                            vrootPath: vrootPath, gpuPath: gpuPath, initrdRel: path, espRoot: espRoot) {
            throw OtaError("启动组合不满足 DarwinBoot 内存布局约束: " + err)
        }
    }
}

private func currentEspPayloadsIntact(_ espRoot: String) -> Bool {
    do {
        try precheckTargetPaths(espRoot)
        for req in REQUIRED {
            let rp = join(espRoot, req)
            guard let size = try regularSize(rp), size > 0 else { return false }
        }
        if validateKernelMacho(join(espRoot, "EFI/UniXNU/Payloads/kernel.macho")) != nil { return false }
        if validateTrustCache(join(espRoot, "EFI/UniXNU/Payloads/kernel.macho.trustcache")) != nil { return false }
        if validateVrootFile(join(espRoot, "EFI/UniXNU/Payloads/kernel.macho.vroot")) != nil { return false }
        let adtP = join(espRoot, "EFI/UniXNU/Payloads/kernel.macho.adt")
        let ar = parseAdtSlots(adtP)
        if ar.error != nil || !ar.slots.trustCache || !ar.slots.rootPolicies { return false }
        let gpuP = join(espRoot, GPUADDON)
        if validateGpuAddonWithAdt(adtPath: adtP, gpuPath: isRegularFile(gpuP) ? gpuP : nil) != nil { return false }
        guard let td = try? Data(contentsOf: URL(fileURLWithPath: join(espRoot, TOML))) else { return false }
        if !validateUnixnuToml(td, allowLegacyDupPersist: true).isEmpty { return false }
        try validateEntries(td, kernelPath: join(espRoot, WHITELIST[0]), adtPath: adtP,
            tcPath: join(espRoot, WHITELIST[2]), vrootPath: join(espRoot, VROOT),
            gpuPath: isRegularFile(gpuP) ? gpuP : nil,
            espRoot: espRoot)
        return true
    } catch {
        return false
    }
}

func hasBackupForDiscovery(_ root: String) throws -> Bool {
    var failure: Error?
    for dir in generations {
        var st = stat()
        if lstat(join(root, dir), &st) != 0 {
            if errno == ENOENT { continue }
            throw OtaError("无法检查备份目录")
        }
        do {
            _ = try precheckBackup(root, backupDirRel: dir)
            return true
        } catch { failure = error }
    }
    if let failure = failure { throw failure }
    return false
}

func hasAnyValidBackupCandidate(_ espRoot: String) -> Bool {
    (try? restorePlan(espRoot, try readStateStrict(espRoot))) != nil
}

private func readStateStrict(_ espRoot: String) throws -> [String: Any]? {
    let p = join(espRoot, STATE_FILE)
    var st = stat()
    if lstat(p, &st) != 0 {
        if errno == ENOENT { return nil }
        throw OtaError("无法检查 ota-state.json（\(String(cString: strerror(errno)))），为保护原始备份已拒绝继续更新")
    }
    guard (st.st_mode & S_IFMT) == S_IFREG else {
        throw OtaError("ota-state.json 不是普通文件（检测到异常/符号链接），拒绝继续更新")
    }
    guard let data = try? Data(contentsOf: URL(fileURLWithPath: p)),
          let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let phase = obj["phase"] as? String,
          VALID_STATE_PHASES.contains(phase) else {
        throw OtaError("ota-state.json 已损坏或状态阶段非法，为保护原始备份已拒绝继续更新")
    }
    if phase == "backing_up" || phase == "writing" || phase == "complete" || phase == "rolled_back" {
        guard let tv = obj["target_version"] as? String, isValidVersion(tv) else {
            throw OtaError("ota-state.json（phase=\(phase)）缺少有效的 target_version，已拒绝继续更新")
        }
        guard let ms = obj["manifest_sha256"] as? String, isHex64(ms) else {
            throw OtaError("ota-state.json（phase=\(phase)）缺少有效的 manifest_sha256，已拒绝继续更新")
        }
    } else if phase == "rolling_back" || phase == "rolled_back_factory" {
        guard let tv = obj["target_version"] as? String, !tv.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw OtaError("ota-state.json（phase=rolling_back）缺少有效的 target_version，已拒绝继续更新")
        }
        guard let ms = obj["manifest_sha256"] as? String, (ms == "manual-rollback" || isHex64(ms)) else {
            throw OtaError("ota-state.json（phase=rolling_back）缺少有效的 manifest_sha256，已拒绝继续更新")
        }
    }
    var stSchema: Int64? = nil
    if let sv = obj["schema_version"] {
        guard let s = strictNonNegInt64(sv), (s == 1 || s == 2) else {
            throw OtaError("ota-state.json 的 schema_version 非法，已拒绝继续更新")
        }
        stSchema = s
    }
    _ = try strictTargetEpoch(obj, context: STATE_FILE)
    var txVal: String? = nil
    if let tx = obj["tx_id"] {
        guard let txs = tx as? String, !txs.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw OtaError("ota-state.json 的 tx_id 非法，已拒绝继续更新")
        }
        txVal = txs
    }
    if phase == "rolling_back" {
        guard let tv = obj["target_version"] as? String, isValidVersion(tv) || tv == "factory",
              stSchema != 2 || isHex64(obj["manifest_sha256"] as? String ?? "") else {
            throw OtaError("rolling_back 的 target_version 或 manifest_sha256 非法")
        }
    }
    for field in ["history_sha256", "backup_sha256"] {
        if let raw = obj[field] {
            guard let hash = raw as? String, isHex64(hash) || (field == "history_sha256" && hash.isEmpty) else {
                throw OtaError("ota-state.json 的 " + field + " 非法")
            }
        }
    }
    if stSchema == 2 && phase != "rolled_back_factory" && txVal == nil {
        throw OtaError("ota-state.json（schema_version=2, phase=\(phase)）缺少必需的 tx_id，已拒绝继续更新")
    }
    return obj
}

private func writeState(_ espRoot: String, phase: String, version: String, manifestSha: String?, written: [String], txId: String? = nil, extra: [String: Any] = [:]) throws {
    let p = join(espRoot, STATE_FILE)
    var obj: [String: Any] = [
        "schema_version": 2,
        "phase": phase,
        "version": version,
        "target_version": version,
        "written": written,
        "written_files": written,
        "updated_at": nowISO(),
    ]
    if let ms = manifestSha { obj["manifest_sha256"] = ms }
    if let tx = txId { obj["tx_id"] = tx }
    obj.merge(extra) { first, _ in first }
    try writeJSONAtomic(p, obj)
}

private let managed = WHITELIST + [LICENSES_ESP_REL]
private let generations = [PREV_DIR, PREV_OLD_DIR, PREV_STAGING_DIR]
private typealias Record = [String: Any]

private func digestOf(_ path: String) throws -> String {
    guard let h = sha256File(path) else { throw OtaError("无法读取文件摘要 \(path)") }
    return h
}

private func pathPresent(_ path: String) throws -> Bool {
    var st = stat()
    if lstat(path, &st) == 0 { return true }
    if errno == ENOENT { return false }
    throw OtaError("无法检查路径: " + path)
}

private func snapshot(_ root: String, _ paths: [String] = managed) throws -> Record {
    var files: Record = [:]
    for rel in paths {
        let path = join(root, rel)
        if try regularSize(path) == nil { files[rel] = NSNull() }
        else { files[rel] = try digestOf(path) }
    }
    return files
}

private func seedHashes(_ root: String, _ toml: Data? = nil) throws -> [String: String] {
    let data = try toml ?? Data(contentsOf: URL(fileURLWithPath: join(root, TOML)))
    var result: [String: String] = [:]
    for rd in try normalInitrds(data) where !rd.isEmpty {
        result[rd.lowercased()] = try digestOf(join(root, rd))
    }
    return result
}

private func verifySeeds(_ root: String, _ toml: Data?, _ record: Record) throws -> [String: String] {
    let actual = try seedHashes(root, toml)
    guard (record["initrd_sha256"] ?? [:]) as? [String: String] == actual else {
        throw OtaError("initrd seed 内容身份缺失或不一致，拒绝更新或回退")
    }
    return actual
}

private func sourceIdentity(_ root: String, _ cur: Record?) throws -> Record {
    var identity: Record = ["source_version": cur?["version"] ?? "factory", "source_version_sha256": NSNull(),
                            "source_files": try snapshot(root), "initrd_sha256": try seedHashes(root)]
    if cur != nil { identity["source_version_sha256"] = try digestOf(join(root, VERSION_FILE)) }
    return identity
}

private func shortDigest(_ val: Any?, other: Any? = nil) -> String {
    guard let s = val as? String else { return String(describing: val ?? "nil") }
    if let o = other as? String, s != o, s.prefix(12) == o.prefix(12) { return s }
    return String(s.prefix(12))
}

private func formatVersionFileMismatches(_ files: Record, _ actual: [String: Any]) -> ([String], String) {
    let keys = Set(files.map { $0.0 }).union(actual.map { $0.0 }).sorted()
    var diffs: [String] = []
    var lines: [String] = []
    for rel in keys {
        let inWant = files[rel] != nil
        let inLive = actual[rel] != nil
        let want = files[rel]
        let live = actual[rel]
        let wantStr = want as? String
        let liveStr = live as? String
        let wantNull = want == nil || want is NSNull
        let liveNull = live == nil || live is NSNull
        if inWant && inLive && wantNull && liveNull { continue }
        if inWant && inLive && wantStr != nil && liveStr != nil && wantStr == liveStr { continue }
        diffs.append(rel)
        if !inLive || liveNull {
            let tag = !inLive ? "MISSING_KEY" : "MISSING"
            lines.append("  \(rel): \(tag) (want \(shortDigest(want)))")
        } else if !inWant || wantNull {
            let tag = !inWant ? "EXTRA_KEY" : "UNEXPECTED"
            lines.append("  \(rel): \(tag) (live \(shortDigest(live)))")
        } else {
            lines.append("  \(rel): live=\(shortDigest(live, other: want)) want=\(shortDigest(want, other: live))")
        }
    }
    return (diffs, lines.joined(separator: "\n"))
}

private func canInheritModifiedConfig(_ state: Record?, manifest: Record?) -> Bool {
    guard let st = state, (st["phase"] as? String) == "backing_up" else { return false }
    guard let flag = st["allow_modified_config"] as? NSNumber,
          CFGetTypeID(flag) == CFBooleanGetTypeID(),
          flag.boolValue == true else { return false }
    guard let tx = st["tx_id"] as? String, !tx.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return false }
    if let m = manifest {
        guard (st["target_version"] as? String) == (m["version"] as? String),
              (st["manifest_sha256"] as? String) == (m["_manifest_sha256"] as? String) else { return false }
    }
    for k in ["source_version", "source_version_sha256", "source_files", "initrd_sha256"] {
        if st[k] == nil { return false }
    }
    return true
}

private func effectivePrevVerForModifiedToml(_ root: String, cur: Record, actualTomlSha: String, tomlData: Data? = nil) throws -> Record {
    let data = try tomlData ?? Data(contentsOf: URL(fileURLWithPath: join(root, TOML)))
    guard sha256Data(data) == actualTomlSha else {
        throw OtaError("本机 \(TOML) 在校验期间发生变化，已中止更新")
    }
    let errs = validateUnixnuToml(data, allowLegacyDupPersist: false)
    if !errs.isEmpty {
        throw OtaError("本机当前 \(TOML) 未通过严格校验，拒绝使用 --allow-modified-config: " + errs.joined(separator: "; "))
    }
    var eff = cur
    var effFiles = (cur["files"] as? Record) ?? [:]
    effFiles[TOML] = actualTomlSha
    if (cur["config_modified"] as? Bool) == true,
       let prevOrig = cur["original_toml_sha256"] as? String, isHex64(prevOrig) {
        eff["original_toml_sha256"] = prevOrig
    } else {
        eff["original_toml_sha256"] = (cur["files"] as? Record)?[TOML] ?? NSNull()
    }
    eff["files"] = effFiles
    eff["config_modified"] = true
    return eff
}

private func writeExclusiveFsync(_ path: String, _ data: Data) throws {
    let fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o644)
    if fd < 0 {
        if errno == EEXIST { throw CocoaError(.fileWriteFileExists) }
        throw OtaError("创建备份文件失败 \(path): \(String(cString: strerror(errno)))")
    }
    do {
        try data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var sent = 0
            while sent < raw.count {
                let n = write(fd, base.advanced(by: sent), raw.count - sent)
                if n <= 0 { throw OtaError("写入备份文件失败 \(path)") }
                sent += n
            }
        }
        guard fsync(fd) == 0 else { throw OtaError("fsync 备份文件失败 \(path)") }
        close(fd)
    } catch {
        close(fd)
        unlink(path)
        throw error
    }
}

private func saveModifiedTomlBackup(_ root: String, curVer: String, tomlData: Data, expectedSha: String,
                                    existingRel: String? = nil, existingSha: String? = nil) throws -> String {
    if let rel = existingRel, existingSha == expectedSha {
        let ep = join(root, rel)
        if isRegularFile(ep), sha256File(ep) == expectedSha {
            return rel
        }
    }
    let df = DateFormatter()
    df.dateFormat = "yyyyMMdd-HHmmss"
    let base = "\(TOML).bak-pre-ota-\(curVer)-\(df.string(from: Date()))"
    for idx in 0..<1000 {
        let rel = idx == 0 ? base : "\(base)-\(idx)"
        do {
            try writeExclusiveFsync(join(root, rel), tomlData)
            try fsyncDir(join(root, UNIXNU))
            return rel
        } catch let e as CocoaError where e.code == .fileWriteFileExists {
            continue
        }
    }
    throw OtaError("无法创建唯一的 unixnu.toml 备份文件")
}

@discardableResult
private func verifyLiveMatchesVersionFiles(_ root: String, cur: Record, allowModifiedConfig: Bool = false) throws -> Bool {
    guard let files = cur["files"] as? Record, Set(files.map { $0.0 }) == Set(managed) else {
        throw OtaError("ota-version.json 缺少完整 files 记录，拒绝重新备份；请先回退")
    }
    for (rel, v) in files {
        if v is NSNull && !REQUIRED.contains(rel) { continue }
        guard let h = v as? String, isHex64(h) else { throw OtaError("ota-version.json files 摘要非法: \(rel)") }
    }
    let actual = try snapshot(root)
    let (diffs, details) = formatVersionFileMismatches(files, actual)
    if !diffs.isEmpty {
        let onlyToml = (diffs == [TOML] && (files[TOML] as? String) != nil && (actual[TOML] as? String) != nil)
        if onlyToml && allowModifiedConfig, let tomlSha = actual[TOML] as? String {
            _ = try effectivePrevVerForModifiedToml(root, cur: cur, actualTomlSha: tomlSha)
            _ = try verifySeeds(root, nil, cur)
            return true
        }
        if onlyToml {
            throw ModifiedConfigError(message:
                "现用文件与 ota-version.json 的 SHA-256 不一致，疑似混合载荷，拒绝创建新备份：\n\(details)\n" +
                "仅 \(TOML) 与版本记录不一致（常见于临时修改启动参数）。请先恢复原版 unixnu.toml，" +
                "或显式使用 --allow-modified-config（将另存备份并按当前配置快照继续更新，新版本会覆盖 unixnu.toml）。"
            )
        }
        throw OtaError("现用文件与 ota-version.json 的 SHA-256 不一致，疑似混合载荷，拒绝创建新备份：\n\(details)")
    }
    _ = try verifySeeds(root, nil, cur)
    return false
}

@discardableResult
private func verifyVersionStateConsistency(_ root: String, state: Record?, cur: Record?, allowModifiedConfig: Bool = false) throws -> Bool {
    let phase = state?["phase"] as? String
    if phase == "writing" || phase == "rolling_back" { return false }
    if phase == "complete" || phase == "rolled_back" {
        let curEpoch = try cur.map { try strictVersionEpoch($0, context: VERSION_FILE) } ?? 0
        let stEpoch = try state.map { try strictTargetEpoch($0, context: STATE_FILE) } ?? 0
        if cur?["version"] as? String != state?["target_version"] as? String || curEpoch != stEpoch {
            throw OtaError("本机 ota-version.json 缺失或与已完成状态（version/version_epoch）不一致，拒绝更新")
        }
        if phase == "rolled_back", let hash = state?["backup_sha256"] as? String, hash != (try metaHash(root, PREV_DIR)) {
            throw OtaError("回退备份身份不一致")
        }
    }
    if phase == "rolled_back_factory" {
        let meta = try precheckBackup(root)
        let actual = try snapshot(root)
        guard cur == nil, backupPrevVersion(meta) == "factory", let files = meta["files"] as? Record,
              let saved = (state?["source_files"] ?? files) as? NSDictionary, saved.isEqual(to: actual),
              NSDictionary(dictionary: files).isEqual(to: actual.filter { files[$0.0] != nil }) else {
            throw OtaError("回退出厂状态与出厂备份不一致")
        }
        if let hash = state?["backup_sha256"] as? String, hash != (try metaHash(root, PREV_DIR)) {
            throw OtaError("出厂备份身份不一致")
        }
        return false
    }
    let effectiveAllow = allowModifiedConfig && (
        phase == nil || phase == "complete" || phase == "rolled_back" ||
        canInheritModifiedConfig(state, manifest: nil)
    )
    var tomlModified = false
    if let cur = cur {
        tomlModified = try verifyLiveMatchesVersionFiles(root, cur: cur, allowModifiedConfig: effectiveAllow)
    }
    if phase == "backing_up", let st = state, st["source_version"] != nil {
        let identity = try sourceIdentity(root, cur)
        let saved = st.filter { identity[$0.0] != nil }
        guard NSDictionary(dictionary: identity).isEqual(to: saved) else {
            throw OtaError("backing_up 来源与 ota-version.json 或现用文件不一致")
        }
    } else if cur == nil {
        let hasHistory = try (generations + [TOML_PREV, TOML_PREV_STAGING]).contains { try pathPresent(join(root, $0)) }
        if phase == "backing_up" || hasHistory { throw OtaError("缺少 ota-version.json 且存在历史 OTA 痕迹，无法确认出厂版本") }
    }
    return tomlModified
}

private func canonicalizeSeedField(_ record: Record?) -> Record? {
    guard let r = record else { return nil }
    if r["initrd_sha256"] == nil {
        var out = r
        out["initrd_sha256"] = [String: String]()
        return out
    }
    return r
}

private func liveMatchesBackupFiles(_ root: String, _ meta: Record, allowModifiedConfig: Bool = false) throws -> Bool {
    let cur = try installedVersionStrict(root)
    let actual = try snapshot(root)
    var expectedPrev = cur
    if allowModifiedConfig, let c = cur,
       let pvf = meta["previous_version_file"] as? Record,
       (pvf["config_modified"] as? Bool) == true,
       let tomlSha = actual[TOML] as? String {
        expectedPrev = try effectivePrevVerForModifiedToml(root, cur: c, actualTomlSha: tomlSha)
    }
    let seeds = try seedHashes(root)
    let metaPrev: Record? = seeds.isEmpty ? canonicalizeSeedField(meta["previous_version_file"] as? Record) : (meta["previous_version_file"] as? Record)
    let expPrevCmp: Record? = seeds.isEmpty ? canonicalizeSeedField(expectedPrev) : expectedPrev
    guard backupPrevVersion(meta) == (cur?["version"] as? String ?? "factory"),
          (metaPrev as NSDictionary?) == (expPrevCmp as NSDictionary?),
          let files = meta["files"] as? NSDictionary,
          files.isEqual(to: actual),
          (meta["initrd_sha256"] ?? [:]) as? [String: String] == seeds else { return false }
    return true
}

private func metaHash(_ root: String, _ directory: String) throws -> String {
    try digestOf(join(join(root, directory), "ota-backup.json"))
}

private func verifyBackupMatchesState(_ meta: Record, state: Record?, backupSha: String? = nil) throws {
    for field in ["tx_id", "target_version", "manifest_sha256"] {
        if let v = state?[field] as? String, v != meta[field] as? String {
            throw OtaError("备份 \(field) 与中断状态不匹配")
        }
    }
    if let wantBk = state?["backup_sha256"] as? String, let gotBk = backupSha, wantBk != gotBk {
        throw OtaError("备份 metadata SHA-256 与事务状态不匹配")
    }
}

private func restoreBinding(_ meta: Record, _ hash: String) -> [String: String] {
    if strictNonNegInt64(meta["schema_version"]) == 2 {
        return ["tx_id": meta["tx_id"] as! String, "target_version": meta["target_version"] as! String,
                "manifest_sha256": meta["manifest_sha256"] as! String]
    }
    return ["tx_id": "legacy-" + hash, "target_version": "legacy-rollback", "manifest_sha256": hash]
}

private func rollbackCandidate(_ root: String, _ state: Record?) throws -> (String, Record, String) {
    let phase = state?["phase"] as? String
    var errors: [String] = []
    for dir in generations where try pathPresent(join(root, dir)) {
        do {
            let meta = try precheckBackup(root, backupDirRel: dir)
            let hash = try metaHash(root, dir)
            if (phase == nil || phase == "rolled_back_factory" || phase == "rolled_back"), (try? liveMatchesBackupFiles(root, meta)) == true { break }
            if phase == "backing_up" {
                if let history = state?["history_sha256"] {
                    if history as? String != hash { continue }
                } else if dir == PREV_STAGING_DIR || state?["tx_id"] == nil || state?["tx_id"] as? String == meta["tx_id"] as? String { continue }
            } else if phase == "rolling_back", let binding = state?["backup_sha256"] {
                if binding as? String != hash { continue }
                try verifyBackupMatchesState(restoreBinding(meta, hash), state: state, backupSha: hash)
            } else if phase == "writing" || phase == "rolling_back" || phase == "complete" {
                try verifyBackupMatchesState(meta, state: state, backupSha: hash)
            } else if (phase == "rolled_back_factory" || phase == "rolled_back") && state?["backup_sha256"] as? String != hash { continue }
            return (dir, meta, hash)
        } catch { errors.append(String(describing: error)) }
    }
    throw OtaError(errors.isEmpty ? "没有可回退的不同上一版本，已保留所有备份" : errors.joined(separator: "；"))
}

private struct BackupPlan {
    var reuse: String?
    var prior: String?
    var history = ""
}

private func planBackup(_ root: String, _ state: Record?, _ manifest: Record) throws -> BackupPlan {
    let pending = state?["phase"] as? String == "backing_up"
    var history = pending ? state?["history_sha256"] as? String : nil
    let existing = try generations.filter { try pathPresent(join(root, $0)) }
    var plan = BackupPlan()
    for dir in existing {
        var st = stat()
        guard lstat(join(root, dir), &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else { throw OtaError("非法备份目录: " + dir) }
        guard let meta = try? precheckBackup(root, backupDirRel: dir) else {
            if pending, state?["history_sha256"] != nil, try pathPresent(join(join(root, dir), "ota-backup.json")) {
                throw OtaError("备份身份无法确认，拒绝轮换: " + dir)
            }
            continue
        }
        let hash = try metaHash(root, dir)
        if pending, let tx = state?["tx_id"] as? String, meta["tx_id"] as? String == tx {
            try verifyBackupMatchesState(meta, state: state)
            guard try liveMatchesBackupFiles(root, meta, allowModifiedConfig: canInheritModifiedConfig(state, manifest: manifest)) else { throw OtaError("当前事务备份与来源版本、许可证或现用文件不一致") }
            if dir != PREV_OLD_DIR && state?["target_version"] as? String == manifest["version"] as? String
                && state?["manifest_sha256"] as? String == manifest["_manifest_sha256"] as? String {
                guard plan.reuse == nil else { throw OtaError("当前事务存在多个预备份") }
                plan.reuse = dir
            }
        } else if history == hash || (history == nil && plan.prior == nil) {
            plan.prior = dir
            history = hash
        } else if pending && state?["history_sha256"] != nil {
            if dir == PREV_DIR && existing.contains(PREV_OLD_DIR) && (try? liveMatchesBackupFiles(root, meta)) == true {
                continue
            }
            throw OtaError("存在不属于当前事务或历史版本的备份，拒绝轮换: " + dir)
        }
    }
    plan.history = history ?? ""
    if !plan.history.isEmpty && plan.prior == nil { throw OtaError("历史备份缺失或损坏，拒绝轮换") }
    if !existing.isEmpty && plan.prior == nil && plan.reuse == nil && !(pending && state?["source_version"] != nil) {
        throw OtaError("没有可确认的历史备份，拒绝轮换")
    }
    if existing.contains(PREV_OLD_DIR) && existing.contains(PREV_DIR) && plan.prior != PREV_OLD_DIR {
        // Recovery after persisting writing can leave two generations. Only
        // discard the redundant .prev when the restored live source proves it.
        guard state == nil || state?["phase"] as? String == "rolled_back_factory" || state?["phase"] as? String == "rolled_back",
              try liveMatchesBackupFiles(root, precheckBackup(root)) else {
            throw OtaError("备份代关系不明确，拒绝轮换")
        }
        _ = try precheckBackup(root, backupDirRel: PREV_OLD_DIR)
        plan.prior = PREV_OLD_DIR
        plan.history = try metaHash(root, PREV_OLD_DIR)
    }
    if state?["phase"] as? String == "complete", let prior = plan.prior {
        try verifyBackupMatchesState(precheckBackup(root, backupDirRel: prior), state: state, backupSha: try metaHash(root, prior))
    }
    return plan
}

private func promote(_ root: String, _ dir: String?) throws {
    guard let dir = dir, dir != PREV_DIR else { return }
    let prev = join(root, PREV_DIR)
    if FM.fileExists(atPath: prev) { try FM.removeItem(atPath: prev) }
    guard rename(join(root, dir), prev) == 0 else { throw OtaError("提升备份失败") }
    try fsyncDir(join(root, UNIXNU))
}

private func commitStaging(_ root: String) throws {
    let prev = join(root, PREV_DIR)
    if FM.fileExists(atPath: prev) {
        guard rename(prev, join(root, PREV_OLD_DIR)) == 0 else { throw OtaError("切换旧备份目录失败") }
        try fsyncDir(join(root, UNIXNU))
    }
    guard rename(join(root, PREV_STAGING_DIR), prev) == 0 else { throw OtaError("提交新备份目录失败") }
    try fsyncDir(join(root, UNIXNU))
}

private func clearState(_ espRoot: String) throws {
    let p = join(espRoot, STATE_FILE)
    if FM.fileExists(atPath: p) {
        try FM.removeItem(atPath: p)
        try fsyncDir((p as NSString).deletingLastPathComponent)
    }
}

private func validateBackupVersionMeta(_ meta: [String: Any]) throws -> String {
    var schema: Int? = nil
    if let rawSchema = meta["schema_version"] {
        guard let sc64 = strictNonNegInt64(rawSchema), (sc64 == 1 || sc64 == 2) else {
            throw OtaError("备份预检失败：不支持的 schema_version，拒绝回退")
        }
        schema = Int(sc64)
    }
    var pvStr: String? = nil
    if let rawPv = meta["previous_version"], !(rawPv is NSNull) {
        guard let s = rawPv as? String, !s.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw OtaError("备份预检失败：previous_version 字段类型或值非法，拒绝回退")
        }
        pvStr = s
    }
    var fvStr: String? = nil
    if let rawFv = meta["from_version"], !(rawFv is NSNull) {
        guard let s = rawFv as? String, !s.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw OtaError("备份预检失败：from_version 字段类型或值非法，拒绝回退")
        }
        fvStr = s
    }
    var pvfVer: String? = nil
    var hasPvf = false
    if let rawPvf = meta["previous_version_file"], !(rawPvf is NSNull) {
        hasPvf = true
        guard let pvf = rawPvf as? [String: Any],
              let rv = pvf["version"] as? String, !rv.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw OtaError("备份预检失败：previous_version_file.version 缺失或非法，拒绝回退")
        }
        guard isValidVersion(rv) else { throw OtaError("备份 previous_version_file.version 非法") }
        let pvfEpoch = try strictVersionEpoch(pvf, context: "备份 previous_version_file")
        if pvfEpoch > 0 {
            let pvfMs = (pvf["manifest_sha256"] as? String) ?? ""
            guard isHex64(pvfMs) else {
                throw OtaError("备份预检失败：previous_version_file 包含 version_epoch=\(pvfEpoch) 但缺少有效 manifest_sha256，拒绝回退")
            }
        }
        _ = try strictBaseOs(pvf, context: "备份 previous_version_file")
        pvfVer = rv
    }

    if schema == 2 {
        guard let pv = pvStr, let fv = fvStr else {
            throw OtaError("备份预检失败：schema v2 缺少 previous_version 或 from_version，拒绝回退")
        }
        if pv != fv {
            throw OtaError("备份预检失败：previous_version（\(pv)）与 from_version（\(fv)）不一致，拒绝回退")
        }
        if let pvv = pvfVer, pvv != pv {
            throw OtaError("备份预检失败：previous_version_file.version（\(pvv)）与 previous_version（\(pv)）不一致，拒绝回退")
        }
        if pv.lowercased() == "factory" {
            if pv != "factory" || hasPvf {
                throw OtaError("备份预检失败：factory 备份版本必须为小写 factory 且不应包含 previous_version_file，拒绝回退")
            }
        } else if !isValidVersion(pv) {
            throw OtaError("备份预检失败：备份版本字段 '\(pv)' 不符合版本格式规范，拒绝回退")
        }
        guard let btx = meta["tx_id"] as? String, !btx.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw OtaError("备份预检失败：schema v2 备份缺少必需的 tx_id，拒绝回退")
        }
        guard let btv = meta["target_version"] as? String, isValidVersion(btv) else {
            throw OtaError("备份预检失败：schema v2 备份缺少有效的 target_version，拒绝回退")
        }
        guard let bms = meta["manifest_sha256"] as? String, isHex64(bms) else {
            throw OtaError("备份预检失败：schema v2 备份缺少有效的 manifest_sha256，拒绝回退")
        }
        return pv
    }

    if let raw = meta["target_version"] {
        guard let value = raw as? String, isValidVersion(value) else { throw OtaError("备份 target_version 非法") }
    }
    if let raw = meta["manifest_sha256"] {
        guard let value = raw as? String, isHex64(value) else { throw OtaError("备份 manifest_sha256 非法") }
    }
    if let raw = meta["tx_id"] {
        guard let value = raw as? String, !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw OtaError("备份 tx_id 非法")
        }
    }
    let vals = [pvStr, fvStr, pvfVer].compactMap { $0 }
    guard !vals.isEmpty else {
        throw OtaError("备份预检失败：备份元数据缺少可确定的原版本字段，拒绝回退")
    }
    if Set(vals).count > 1 {
        throw OtaError("备份预检失败：备份元数据中的版本字段相互冲突（\(vals.joined(separator: ", "))），拒绝回退")
    }
    if vals[0].lowercased() == "factory" {
        if vals[0] != "factory" || pvfVer != nil {
            throw OtaError("备份预检失败：factory 备份的 previous_version_file 不得包含保留名 factory，拒绝回退")
        }
        return "factory"
    }
    if !isValidVersion(vals[0]) {
        throw OtaError("备份预检失败：备份版本字段 '\(vals[0])' 不符合版本格式规范，拒绝回退")
    }
    return vals[0]
}

private func backupPrevVersion(_ meta: [String: Any]) -> String? {
    try? validateBackupVersionMeta(meta)
}

private let BACKUP_MAX_FILE_BYTES: Int64 = 256 * 1024 * 1024
private let BACKUP_MAX_TOTAL_BYTES: Int64 = 512 * 1024 * 1024

private func backupRawName(_ rel: String) -> String {
    rel == TOML ? "unixnu.toml" : (rel as NSString).lastPathComponent
}

private func backupGzName(_ rel: String) -> String {
    backupRawName(rel) + ".gz"
}

private func backupGzPath(_ espRoot: String, _ rel: String, backupDirRel: String = PREV_DIR) -> String {
    join(join(espRoot, backupDirRel), backupGzName(rel))
}

private func backupIsGzip(_ meta: Record) throws -> Bool {
    guard let rawFmt = meta["format"] else {
        if meta["compressed_files"] != nil {
            throw OtaError("备份元数据缺少 format=gzip 但包含 compressed_files，已拒绝")
        }
        return false
    }
    guard let fmt = rawFmt as? String else {
        throw OtaError("备份元数据 format 字段类型非法")
    }
    if fmt == "raw" {
        if meta["compressed_files"] != nil {
            throw OtaError("备份元数据 format=raw 不应包含 compressed_files，已拒绝")
        }
        return false
    }
    if fmt == "gzip" {
        guard strictNonNegInt64(meta["schema_version"]) == 2 else {
            throw OtaError("gzip 备份必须使用 schema_version=2，已拒绝")
        }
        return true
    }
    throw OtaError("不支持的备份格式: \(fmt)")
}

private let MANAGED_OTA_TMPS: [String] =
    (WHITELIST + [LICENSES_ESP_REL, TOML_PREV, VERSION_FILE, STATE_FILE]).map { $0 + ".ota-tmp" }

private func abandonedTmpBytes(_ espRoot: String, remove: Bool) throws -> Int64 {
    var total: Int64 = 0
    var syncedDirs = Set<String>()
    for rel in MANAGED_OTA_TMPS {
        let p = join(espRoot, rel)
        var st = stat()
        guard lstat(p, &st) == 0 else { continue }
        guard (st.st_mode & S_IFMT) == S_IFREG else { continue }
        total += Int64(st.st_size)
        if remove {
            guard unlink(p) == 0 else {
                throw OtaError("清理残留临时文件失败: \(rel) (\(String(cString: strerror(errno))))")
            }
            let d = (p as NSString).deletingLastPathComponent
            if syncedDirs.insert(d).inserted {
                try fsyncDir(d)
            }
        }
    }
    return total
}

private func writeAllFD(_ fd: Int32, _ data: Data) -> Bool {
    data.withUnsafeBytes { buf in
        var off = 0
        while off < buf.count {
            let n = write(fd, buf.baseAddress! + off, buf.count - off)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { return false }
            off += n
        }
        return true
    }
}

private func prepareEmptyPrivateDir(_ dir: String) throws {
    var st = stat()
    if lstat(dir, &st) == 0 {
        guard (st.st_mode & S_IFMT) == S_IFDIR else {
            throw OtaError("临时目录路径不是目录: \(dir)")
        }
        guard chmod(dir, 0o700) == 0 else {
            throw OtaError("无法设置临时目录权限 0700: \(dir) (\(String(cString: strerror(errno))))")
        }
        for item in try FM.contentsOfDirectory(atPath: dir) {
            try FM.removeItem(atPath: join(dir, item))
        }
    } else {
        try FM.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    }
}

private func forwardAndRollbackPeakBytes(order: [String], oldInfo: [String: (sha: String?, size: Int64)],
                                         newInfo: [String: (sha: String?, size: Int64)],
                                         curTomlPrevSize: Int64, oldTomlSize: Int64,
                                         licOld: (sha: String?, size: Int64),
                                         licNew: (sha: String?, size: Int64)?,
                                         curInfo: [String: (sha: String?, size: Int64)]? = nil,
                                         licCur: (sha: String?, size: Int64)? = nil) -> (forwardPeak: Int64, rollbackPeak: Int64, netFinal: Int64) {
    // Model step 0: rewriting unixnu.toml.prev before payload writes.
    var cumNet: Int64 = 0
    var fwdPeak: Int64 = 0
    if oldTomlSize > 0 {
        fwdPeak = max(fwdPeak, oldTomlSize)
        cumNet += oldTomlSize - curTomlPrevSize
    }
    let rbOrder = WHITELIST.filter { $0 != TOML } + [LICENSES_ESP_REL, TOML]
    var curState: [String: (sha: String?, size: Int64)] = [:]
    for rel in rbOrder {
        if rel == LICENSES_ESP_REL {
            curState[rel] = licCur ?? licOld
        } else {
            curState[rel] = curInfo?[rel] ?? oldInfo[rel] ?? (nil, 0)
        }
    }
    var maxRbReq: Int64 = 0
    func evalRollbackPrefix() {
        var rCum: Int64 = 0
        var rPeak: Int64 = 0
        for rel in rbOrder {
            let target = (rel == LICENSES_ESP_REL) ? licOld : (oldInfo[rel] ?? (nil, 0))
            let cur = curState[rel] ?? (nil, 0)
            if target.sha == nil {
                rCum -= cur.size
                continue
            }
            if cur.sha == target.sha { continue }
            rPeak = max(rPeak, rCum + target.size)
            rCum += target.size - cur.size
        }
        if rPeak > 0 {
            maxRbReq = max(maxRbReq, cumNet + rPeak)
        }
    }
    evalRollbackPrefix()
    for rel in order {
        guard let ni = newInfo[rel], ni.sha != nil else { continue }
        let cur = curState[rel] ?? (nil, 0)
        fwdPeak = max(fwdPeak, cumNet + ni.size)
        cumNet += ni.size - cur.size
        curState[rel] = ni
        evalRollbackPrefix()
    }
    if let ln = licNew, ln.sha != nil {
        let cur = curState[LICENSES_ESP_REL] ?? (nil, 0)
        fwdPeak = max(fwdPeak, cumNet + ln.size)
        cumNet += ln.size - cur.size
        curState[LICENSES_ESP_REL] = ln
        evalRollbackPrefix()
    }
    return (fwdPeak, maxRbReq, cumNet)
}

private func dirTreeBytes(_ path: String) -> Int64 {
    var st = stat()
    guard lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else { return 0 }
    var total: Int64 = 0
    if let items = try? FM.contentsOfDirectory(atPath: path) {
        for fn in items {
            let p = join(path, fn)
            var cst = stat()
            if lstat(p, &cst) == 0 {
                if (cst.st_mode & S_IFMT) == S_IFREG { total += Int64(cst.st_size) }
                else if (cst.st_mode & S_IFMT) == S_IFDIR { total += dirTreeBytes(p) }
            }
        }
    }
    return total
}

private func gzipCompressAtomic(_ src: String, _ dst: String) throws -> (sha256: String, size: Int64) {
    let dir = (dst as NSString).deletingLastPathComponent
    try FM.createDirectory(atPath: dir, withIntermediateDirectories: true)
    let tmp = dst + ".ota-tmp"
    let srcFd = open(src, O_RDONLY | O_NOFOLLOW)
    if srcFd < 0 { throw OtaError("无法读取待压缩文件: \(src) (\(String(cString: strerror(errno))))") }
    var srcSt = stat()
    guard fstat(srcFd, &srcSt) == 0, (srcSt.st_mode & S_IFMT) == S_IFREG else {
        close(srcFd)
        throw OtaError("待压缩路径不是普通文件: \(src)")
    }
    let fi = FileHandle(fileDescriptor: srcFd, closeOnDealloc: true)
    defer { try? fi.close() }
    let fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0o644)
    if fd < 0 { throw OtaError("无法创建压缩临时文件: \(tmp) (\(String(cString: strerror(errno))))") }
    let fo = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: "/usr/bin/gzip")
    proc.arguments = ["-n", "-6", "-c"]
    proc.standardInput = fi
    proc.standardOutput = fo
    proc.standardError = FileHandle.nullDevice
    do { try proc.run() } catch {
        close(fd); unlink(tmp)
        throw OtaError("无法启动 gzip 压缩: \(error)")
    }
    proc.waitUntilExit()
    let syncRc = proc.terminationStatus == 0 ? fsync(fd) : -1
    let syncErr = errno
    let closeRc = close(fd)
    if proc.terminationStatus != 0 {
        unlink(tmp)
        throw OtaError("gzip 压缩失败（rc=\(proc.terminationStatus)）: \(src)")
    }
    if syncRc != 0 {
        unlink(tmp)
        throw OtaError("压缩文件同步失败: \(tmp) (\(String(cString: strerror(syncErr))))")
    }
    if closeRc != 0 {
        unlink(tmp)
        throw OtaError("关闭压缩文件失败: \(tmp)")
    }
    guard let sz = try regularSize(tmp), sz > 0, let h = sha256File(tmp) else {
        unlink(tmp)
        throw OtaError("压缩文件校验失败: \(tmp)")
    }
    if rename(tmp, dst) != 0 {
        let re = errno
        unlink(tmp)
        throw OtaError("替换压缩文件失败: \(dst) (\(String(cString: strerror(re))))")
    }
    try fsyncDir(dir)
    return (h, sz)
}

private func gunzipAtomic(_ src: String, _ dst: String, maxBytes: Int64, expectedSha: String? = nil, expectedSize: Int64? = nil) throws -> (sha256: String, size: Int64) {
    let dir = (dst as NSString).deletingLastPathComponent
    try FM.createDirectory(atPath: dir, withIntermediateDirectories: true)
    let tmp = dst + ".ota-tmp"
    let srcFd = open(src, O_RDONLY | O_NOFOLLOW)
    if srcFd < 0 { throw OtaError("无法读取压缩备份文件: \(src) (\(String(cString: strerror(errno))))") }
    var srcSt = stat()
    guard fstat(srcFd, &srcSt) == 0, (srcSt.st_mode & S_IFMT) == S_IFREG else {
        close(srcFd)
        throw OtaError("压缩备份路径不是普通文件: \(src)")
    }
    let fi = FileHandle(fileDescriptor: srcFd, closeOnDealloc: true)
    defer { try? fi.close() }
    guard let magic = try fi.read(upToCount: 3), magic == Data([0x1F, 0x8B, 0x08]) else {
        throw OtaError("压缩备份不是有效的 gzip（deflate）格式: \(src)")
    }
    try fi.seek(toOffset: 0)
    let fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0o644)
    if fd < 0 { throw OtaError("无法创建解压临时文件: \(tmp) (\(String(cString: strerror(errno))))") }
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: "/usr/bin/gzip")
    proc.arguments = ["-dc"]
    proc.standardInput = fi
    let pipe = Pipe()
    proc.standardOutput = pipe
    proc.standardError = FileHandle.nullDevice
    do { try proc.run() } catch {
        close(fd); unlink(tmp)
        throw OtaError("无法启动 gzip 解压: \(error)")
    }
    let input = pipe.fileHandleForReading
    defer {
        try? input.close()
        if proc.isRunning { proc.terminate() }
        proc.waitUntilExit()
    }
    var hasher = SHA256()
    var total: Int64 = 0
    var failedMsg: String? = nil
    while true {
        let cap = min(65536, maxBytes >= total ? Int(min(Int64(65536), maxBytes - total + 1)) : 1)
        let chunk: Data
        do { chunk = try input.read(upToCount: cap) ?? Data() }
        catch { failedMsg = "读取解压流失败: \(error)"; break }
        if chunk.isEmpty { break }
        total += Int64(chunk.count)
        if total > maxBytes {
            failedMsg = "解压后超过大小上限（>\(maxBytes) B）: \(src)"
            break
        }
        hasher.update(data: chunk)
        if !writeAllFD(fd, chunk) {
            failedMsg = "写入解压临时文件失败: \(tmp)"
            break
        }
    }
    try? input.close()
    if failedMsg != nil && proc.isRunning { proc.terminate() }
    proc.waitUntilExit()
    if let fm = failedMsg {
        close(fd); unlink(tmp)
        throw OtaError(fm)
    }
    if proc.terminationStatus != 0 {
        close(fd); unlink(tmp)
        throw OtaError("压缩备份解压失败或数据损坏（rc=\(proc.terminationStatus)）: \(src)")
    }
    let syncRc = fsync(fd)
    let syncErr = errno
    let closeRc = close(fd)
    if syncRc != 0 {
        unlink(tmp)
        throw OtaError("解压文件同步失败: \(tmp) (\(String(cString: strerror(syncErr))))")
    }
    if closeRc != 0 {
        unlink(tmp)
        throw OtaError("关闭解压文件失败: \(tmp)")
    }
    let gotSha = hasher.finalize().map { String(format: "%02x", $0) }.joined()
    if let es = expectedSize, total != es {
        unlink(tmp)
        throw OtaError("解压大小不匹配（期望 \(es) 实际 \(total)）: \(src)")
    }
    if let eh = expectedSha, gotSha != eh {
        unlink(tmp)
        throw OtaError("解压后 SHA-256 不匹配: \(src)")
    }
    if rename(tmp, dst) != 0 {
        let re = errno
        unlink(tmp)
        throw OtaError("替换解压文件失败: \(dst) (\(String(cString: strerror(re))))")
    }
    try fsyncDir(dir)
    return (gotSha, total)
}

private struct StagedGzipBackup {
    let dir: String
    let files: Record
    let compressedFiles: [String: Record]
    let totalGzBytes: Int64
}

private func stageGzipBackupLocal(_ espRoot: String, into dir: String) throws -> StagedGzipBackup {
    guard currentEspPayloadsIntact(espRoot) else { throw OtaError("当前启动文件不完整或损坏，拒绝创建压缩备份") }
    try prepareEmptyPrivateDir(dir)
    var backupFiles: Record = [:]
    var compressed: [String: Record] = [:]
    var gzTotal: Int64 = 0
    var rawTotal: Int64 = 0
    for rel in WHITELIST + [LICENSES_ESP_REL] {
        let src = join(espRoot, rel)
        var st = stat()
        if lstat(src, &st) != 0 {
            if errno == ENOENT {
                backupFiles[rel] = NSNull()
                continue
            }
            throw OtaError("无法读取待备份文件 \(rel)（\(String(cString: strerror(errno)))），已中止更新")
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            throw OtaError("待备份路径 \(rel) 不是普通文件（可能是目录或符号链接），已中止更新")
        }
        let rawSz = Int64(st.st_size)
        guard rawSz >= 0 && rawSz <= BACKUP_MAX_FILE_BYTES && rawSz <= (BACKUP_MAX_TOTAL_BYTES - rawTotal) else {
            throw OtaError("待备份文件大小超出限制（单文件 <= 256 MiB，总计 <= 512 MiB）: \(rel)")
        }
        guard let srcHash = sha256File(src) else { throw OtaError("无法计算源文件校验值: \(rel)") }
        let gzName = backupGzName(rel)
        let gzDst = join(dir, gzName)
        let (gzSha, gzSz) = try gzipCompressAtomic(src, gzDst)
        backupFiles[rel] = srcHash
        compressed[rel] = ["path": gzName, "sha256": gzSha, "size": gzSz, "raw_size": rawSz]
        gzTotal += gzSz
        rawTotal += rawSz
    }
    return StagedGzipBackup(dir: dir, files: backupFiles, compressedFiles: compressed, totalGzBytes: gzTotal)
}

private func materializeGzipBackup(_ espRoot: String, meta: Record, backupDirRel: String, into workDir: String) throws {
    try prepareEmptyPrivateDir(workDir)
    guard let files = meta["files"] as? Record,
          let comp = meta["compressed_files"] as? [String: Record] else {
        throw OtaError("压缩备份缺少 files 或 compressed_files 记录")
    }
    let managedSet = Set(WHITELIST + [LICENSES_ESP_REL])
    guard Set(files.map { k, _ in k }) == managedSet else {
        throw OtaError("压缩备份 files 必须包含完整受管文件键集合")
    }
    let nonNullKeys = Set(files.compactMap { $0.1 is NSNull ? nil : $0.0 })
    guard Set(comp.map { k, _ in k }) == nonNullKeys else {
        throw OtaError("压缩备份 compressed_files 与 files 不一致")
    }
    var remainingRaw = BACKUP_MAX_TOTAL_BYTES
    for rel in WHITELIST + [LICENSES_ESP_REL] {
        let rawName = backupRawName(rel)
        let gzName = backupGzName(rel)
        if try pathPresent(join(join(espRoot, backupDirRel), rawName)) {
            throw OtaError("压缩备份目录存在未预期的未压缩文件: \(rawName)")
        }
        guard let val = files[rel], !(val is NSNull) else {
            if try pathPresent(join(join(espRoot, backupDirRel), gzName)) {
                throw OtaError("压缩备份元数据声明 \(rel) 为 null 或缺失，但存在 \(gzName)")
            }
            continue
        }
        guard let h = val as? String, isHex64(h),
              let entry = comp[rel],
              let pName = entry["path"] as? String, pName == gzName,
              let gzSha = entry["sha256"] as? String, isHex64(gzSha),
              let gzSize = strictNonNegInt64(entry["size"]), gzSize > 0, gzSize <= BACKUP_MAX_TOTAL_BYTES,
              let rawSize = strictNonNegInt64(entry["raw_size"]), rawSize >= 0, rawSize <= BACKUP_MAX_FILE_BYTES,
              (rawSize > 0 || rel == LICENSES_ESP_REL),
              rawSize <= remainingRaw else {
            throw OtaError("压缩备份条目元数据非法: \(rel)")
        }
        let gzSrc = join(join(espRoot, backupDirRel), gzName)
        guard isRegularFile(gzSrc), fileSize(gzSrc) == gzSize, sha256File(gzSrc) == gzSha else {
            throw OtaError("压缩备份文件缺失或校验失败: \(gzSrc)")
        }
        let outDst = join(workDir, rawName)
        _ = try gunzipAtomic(gzSrc, outDst, maxBytes: rawSize, expectedSha: h, expectedSize: rawSize)
        remainingRaw -= rawSize
    }
}

private func backupSrcPath(_ espRoot: String, _ rel: String, backupDirRel: String = PREV_DIR) -> String {
    if rel == TOML {
        let inDir = join(join(espRoot, backupDirRel), "unixnu.toml")
        var st = stat()
        if lstat(inDir, &st) == 0 { return inDir }
        if errno == ENOENT && (backupDirRel == PREV_DIR || backupDirRel == PREV_OLD_DIR) {
            return join(espRoot, TOML_PREV)
        }
        return inDir
    }
    return join(join(espRoot, backupDirRel), (rel as NSString).lastPathComponent)
}

private func createBackupAtomic(_ espRoot: String, targetVersion: String, manifestSha: String?, txId: String,
                                prebuiltGzip: StagedGzipBackup? = nil, prevVerOverride: Record? = nil) throws -> Record {
    let staging = join(espRoot, PREV_STAGING_DIR)
    guard currentEspPayloadsIntact(espRoot) else { throw OtaError("当前启动文件不完整或损坏，拒绝创建新备份") }
    if FM.fileExists(atPath: staging) { try FM.removeItem(atPath: staging) }
    try FM.createDirectory(atPath: staging, withIntermediateDirectories: true)

    var meta: [String: Any] = [:]
    do {
        var backupFiles: [String: Any] = [:]
        var compressedMeta: [String: Record]? = nil
        if let gz = prebuiltGzip {
            for (rel, entry) in gz.compressedFiles {
                guard let gzName = entry["path"] as? String,
                      let gzSha = entry["sha256"] as? String else {
                    throw OtaError("内部错误：预压缩备份元数据非法: \(rel)")
                }
                let src = join(gz.dir, gzName)
                let dst = join(staging, gzName)
                try copyFsync(src, dst)
                guard let got = sha256File(dst), got == gzSha else {
                    throw OtaError("写入压缩备份 \(rel) 校验失败，已中止（未写入新文件）")
                }
            }
            backupFiles = gz.files
            compressedMeta = gz.compressedFiles
        } else {
            for rel in WHITELIST + [LICENSES_ESP_REL] {
                let src = join(espRoot, rel)
                var st = stat()
                if lstat(src, &st) != 0 {
                    if errno == ENOENT {
                        backupFiles[rel] = NSNull()
                        continue
                    }
                    throw OtaError("无法读取待备份文件 \(rel)（\(String(cString: strerror(errno)))），已中止更新")
                }
                guard (st.st_mode & S_IFMT) == S_IFREG else {
                    throw OtaError("待备份路径 \(rel) 不是普通文件（可能是目录或符号链接），已中止更新")
                }
                guard let srcHash = sha256File(src) else { throw OtaError("无法计算源文件校验值: \(rel)") }
                let dst = join(staging, rel == TOML ? "unixnu.toml" : (rel as NSString).lastPathComponent)
                try copyFsync(src, dst)
                guard let dstHash = sha256File(dst), dstHash == srcHash else {
                    throw OtaError("备份 \(rel) 校验失败，已中止（未写入新文件）")
                }
                backupFiles[rel] = srcHash
            }
        }
        let prevVerObj = try prevVerOverride ?? installedVersionStrict(espRoot)
        let prevVerStr = (prevVerObj?["version"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "factory"
        meta = [
            "schema_version": 2,
            "created_at": nowISO(),
            "previous_version": prevVerStr,
            "from_version": prevVerStr,
            "previous_version_file": prevVerObj ?? NSNull(),
            "target_version": targetVersion,
            "files": backupFiles,
            "initrd_sha256": try seedHashes(espRoot),
        ]
        if let cm = compressedMeta {
            meta["format"] = "gzip"
            meta["compressed_files"] = cm
        }
        if let ms = manifestSha { meta["manifest_sha256"] = ms }
        meta["tx_id"] = txId
        try writeJSONAtomic(join(staging, "ota-backup.json"), meta)
        try fsyncDir(staging)
        _ = try precheckBackup(espRoot, backupDirRel: PREV_STAGING_DIR)
    } catch {
        try? FM.removeItem(atPath: staging)
        throw OtaError("新备份创建或预检未通过，已保留原有备份并中止更新: \(error)")
    }
    try doSync()

    try commitStaging(espRoot)
    return meta
}

private func precheckBackup(_ espRoot: String, backupDirRel: String = PREV_DIR) throws -> [String: Any] {
    let metaPath = join(join(espRoot, backupDirRel), "ota-backup.json")
    var st = stat()
    guard lstat(join(espRoot, backupDirRel), &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR,
          try regularSize(metaPath) != nil else { throw OtaError("没有找到可回退的完整备份") }
    guard let meta = readJSONDict(metaPath),
          let files = meta["files"] as? [String: Any], !files.isEmpty else {
        throw OtaError("没有找到可回退的完整备份（\(metaPath)）")
    }
    _ = try validateBackupVersionMeta(meta)
    let isGzip = try backupIsGzip(meta)
    let whitelistSet = Set(WHITELIST + [LICENSES_ESP_REL])
    for (rel, _) in files {
        if !whitelistSet.contains(rel) {
            throw OtaError("备份预检失败：备份元数据包含白名单之外的路径 \(rel)，拒绝回退（未改动任何文件）")
        }
    }
    for req in REQUIRED {
        guard let v = files[req], !(v is NSNull) else {
            throw OtaError("备份预检失败：缺少必需文件记录或记录为空 \(req)，拒绝回退（未改动任何文件）")
        }
    }
    let gpuRel = "EFI/UniXNU/Payloads/kernel.macho.gpuaddon"
    guard files[gpuRel] != nil else {
        throw OtaError("备份预检失败：备份元数据缺少 \(gpuRel) 记录，拒绝回退（未改动任何文件）")
    }
    var verifyDir: String? = nil
    defer { if let vd = verifyDir { try? FM.removeItem(atPath: vd) } }
    if isGzip {
        let vd = try makeTempDir("unixnu-ota-gzchk-")
        verifyDir = vd
        try materializeGzipBackup(espRoot, meta: meta, backupDirRel: backupDirRel, into: vd)
    } else {
        for rel in WHITELIST + [LICENSES_ESP_REL] {
            let gzName = backupGzName(rel)
            if try pathPresent(join(join(espRoot, backupDirRel), gzName)) {
                throw OtaError("备份预检失败：未压缩备份目录存在未预期的压缩文件 \(gzName)，拒绝回退")
            }
        }
    }
    func srcFor(_ rel: String) -> String {
        if let vd = verifyDir { return join(vd, backupRawName(rel)) }
        return backupSrcPath(espRoot, rel, backupDirRel: backupDirRel)
    }
    for (rel, val) in files {
        if val is NSNull {
            if rel != gpuRel && rel != LICENSES_ESP_REL {
                throw OtaError("备份预检失败：非可选文件 \(rel) 不允许为 null，拒绝回退（未改动任何文件）")
            }
            if !isGzip {
                let bsrc = backupSrcPath(espRoot, rel, backupDirRel: backupDirRel)
                if try regularSize(bsrc) != nil {
                    throw OtaError("备份预检失败：元数据声明 \(rel) 为 null，但备份目录存在该文件，拒绝回退（未改动任何文件）")
                }
            }
            continue
        }
        guard let h = val as? String, isHex64(h) else {
            throw OtaError("备份预检失败：文件 \(rel) 的校验值格式非法，拒绝回退（未改动任何文件）")
        }
        let src = srcFor(rel)
        guard isRegularFile(src) else {
            throw OtaError("备份预检失败：备份文件缺失 \(src)，拒绝回退（未改动任何文件）")
        }
        let sz = fileSize(src)
        if sz < 0 || (sz == 0 && rel != LICENSES_ESP_REL) {
            throw OtaError("备份预检失败：备份文件为空（0 字节，EFI 将拒绝启动）\(src)，拒绝回退（未改动任何文件）")
        }
        if rel.hasSuffix(".trustcache") && sz > TRUSTCACHE_MAX_BYTES {
            throw OtaError("备份预检失败：备份 trustcache 超过 16 MiB 上限 \(src)，拒绝回退")
        }
        guard let got = sha256File(src), got == h else {
            throw OtaError("备份预检失败：备份文件 \(src) 已损坏（SHA-256 不符），拒绝回退（未改动任何文件）")
        }
    }
    if let kerr = validateKernelMacho(srcFor("EFI/UniXNU/Payloads/kernel.macho")) {
        throw OtaError("备份预检失败：\(kerr)，拒绝回退（未改动任何文件）")
    }
    if let tcerr = validateTrustCache(srcFor("EFI/UniXNU/Payloads/kernel.macho.trustcache")) {
        throw OtaError("备份预检失败：\(tcerr)，拒绝回退（未改动任何文件）")
    }
    let tomlSrc = srcFor(TOML)
    guard let tomlData = try? Data(contentsOf: URL(fileURLWithPath: tomlSrc)) else {
        throw OtaError("备份预检失败：无法读取备份的 unixnu.toml，拒绝回退")
    }
    let terrs = validateUnixnuToml(tomlData, allowLegacyDupPersist: true)
    if !terrs.isEmpty {
        throw OtaError("备份预检失败：备份的 unixnu.toml 未通过安全校验（\(terrs.joined(separator: "; "))），拒绝回退")
    }
    let vrootSrc = srcFor("EFI/UniXNU/Payloads/kernel.macho.vroot")
    if let verr = validateVrootFile(vrootSrc) {
        throw OtaError("备份预检失败：备份的 vroot 无效（\(verr)），拒绝回退（未改动任何文件）")
    }
    let adtSrc = srcFor("EFI/UniXNU/Payloads/kernel.macho.adt")
    let ar = parseAdtSlots(adtSrc)
    if let ae = ar.error {
        throw OtaError("备份预检失败：备份的 ADT 无效（\(ae)），拒绝回退（未改动任何文件）")
    }
    if !ar.slots.trustCache || !ar.slots.rootPolicies {
        throw OtaError("备份预检失败：备份的 ADT 缺少 TrustCache 或 RootPolicies 槽位，拒绝回退（未改动任何文件）")
    }
    let defRd = defaultEntryInitrdPath(tomlData)
    if let rdErr = validateInitrdWithAdt(adtPath: adtSrc, hasInitrd: defaultEntryHasInitrd(tomlData), initrdRel: defRd, rootDir: espRoot) {
        throw OtaError("备份预检失败：备份的 initrd 与 ADT 不兼容或本机 initrd 文件无效（\(rdErr)），拒绝回退（未改动任何文件）")
    }
    let gpuVal = files[gpuRel]
    let gpuSrc: String? = (gpuVal != nil && !(gpuVal is NSNull)) ? srcFor(gpuRel) : nil
    if let gerr = validateGpuAddonWithAdt(adtPath: adtSrc, gpuPath: gpuSrc) {
        throw OtaError("备份预检失败：备份的 ADT 与 GPU addon 不兼容（\(gerr)），拒绝回退（未改动任何文件）")
    }
    try validateEntries(tomlData,
        kernelPath: srcFor("EFI/UniXNU/Payloads/kernel.macho"),
        adtPath: adtSrc,
        tcPath: srcFor("EFI/UniXNU/Payloads/kernel.macho.trustcache"),
        vrootPath: vrootSrc,
        gpuPath: gpuSrc,
        espRoot: espRoot)
    _ = try verifySeeds(espRoot, tomlData, meta)
    if let nested = meta["previous_version_file"] as? Record, let raw = nested["initrd_sha256"] {
        guard let recorded = raw as? [String: String], recorded == (meta["initrd_sha256"] ?? [:]) as? [String: String] else {
            throw OtaError("备份 previous_version_file.initrd_sha256 不一致")
        }
    }
    if let nested = meta["previous_version_file"] as? Record, let raw = nested["files"] {
        guard let recorded = raw as? Record, NSDictionary(dictionary: recorded).isEqual(to: files.filter { recorded[$0.0] != nil }) else {
            throw OtaError("备份 previous_version_file.files 与实际备份不一致")
        }
    }
    if let licVal = files[LICENSES_ESP_REL], !(licVal is NSNull) {
        guard let licH = licVal as? String, isHex64(licH) else {
            throw OtaError("备份预检失败：备份的 \(LICENSES) 摘要格式非法，拒绝回退（未改动任何文件）")
        }
        let licSrc = srcFor(LICENSES_ESP_REL)
        if !isRegularFile(licSrc) || sha256File(licSrc) != licH {
            throw OtaError("备份预检失败：备份的 \(LICENSES) 缺失或哈希不匹配，拒绝回退（未改动任何文件）")
        }
    }
    return meta
}

private struct RestorePlan {
    let directory: String
    let meta: Record
    let hash: String
    let ordered: [(String, Any)]
    let net: Int64
    let protectedFiles: Record
}

private func restorePlan(_ espRoot: String, _ state: Record?, reclaimTmps: Bool = false) throws -> RestorePlan {
    try precheckTargetPaths(espRoot)
    let (directory, meta, hash) = try rollbackCandidate(espRoot, state)
    let isGzip = try backupIsGzip(meta)
    let comp = meta["compressed_files"] as? [String: Record]
    let files = meta["files"] as! [String: Any]
    let restoreRels = WHITELIST + (files[LICENSES_ESP_REL] != nil ? [LICENSES_ESP_REL] : [])
    let items = restoreRels.compactMap { rel -> (String, Any)? in
        guard let v = files[rel] else { return nil }
        return (rel, v)
    }
    let ordered = items.filter { $0.0 != TOML } + items.filter { $0.0 == TOML }

    // R6-08: Simulate step-by-step cumulative net-growth peak + temp copy space across ALL restored files
    var cumNet: Int64 = 0
    var peakNeed: Int64 = 0
    for (rel, val) in ordered {
        let dst = join(espRoot, rel)
        let curSz = try regularSize(dst) ?? 0
        if val is NSNull {
            cumNet -= curSz
            continue
        }
        let h = val as! String
        if isRegularFile(dst), let eh = sha256File(dst), eh == h { continue }
        let ssz: Int64
        if isGzip {
            guard let rs = comp?[rel].flatMap({ strictNonNegInt64($0["raw_size"]) }) else {
                throw OtaError("压缩备份缺少 raw_size 记录: \(rel)")
            }
            ssz = rs
        } else {
            let src = backupSrcPath(espRoot, rel, backupDirRel: directory)
            guard let sz = try regularSize(src) else { throw OtaError("备份文件缺失") }
            ssz = sz
        }
        peakNeed = max(peakNeed, cumNet + ssz)
        cumNet += ssz - curSz
    }
    let tmpReclaim = try abandonedTmpBytes(espRoot, remove: false)
    let rbNeed: Int64 = peakNeed > 0 ? (peakNeed + 2 * 1024 * 1024) : (64 * 1024)
    let rbFree = espFreeBytes(espRoot) + tmpReclaim
    if rbFree < rbNeed {
        throw OtaError("回退预检失败：macos_esp 剩余空间不足（累计峰值需要至少 \(rbNeed / 1048576) MiB，当前 \(rbFree / 1048576) MiB）")
    }
    if reclaimTmps && tmpReclaim > 0 {
        _ = try abandonedTmpBytes(espRoot, remove: true)
    }
    return RestorePlan(directory: directory, meta: meta, hash: hash, ordered: ordered, net: cumNet,
                       protectedFiles: try snapshot(espRoot, PROTECTED_CHECK))
}

private func restoreBackup(_ espRoot: String, expectedState: Record?) throws -> String {
    let plan = try restorePlan(espRoot, expectedState, reclaimTmps: true)
    let meta = plan.meta
    let isGzip = try backupIsGzip(meta)
    let comp = meta["compressed_files"] as? [String: Record]
    let prevVerVal = try validateBackupVersionMeta(meta)
    let vf = join(espRoot, VERSION_FILE)
    let binding = restoreBinding(meta, plan.hash)
    try writeState(espRoot, phase: "rolling_back", version: binding["target_version"]!,
                   manifestSha: binding["manifest_sha256"], written: [], txId: binding["tx_id"],
                   extra: ["backup_sha256": plan.hash])
    try doSync()
    for (rel, val) in plan.ordered {
        let dst = join(espRoot, rel)
        if val is NSNull {
            if isRegularFile(dst) {
                guard unlink(dst) == 0 else {
                    throw OtaError("删除 \(rel) 失败: \(String(cString: strerror(errno)))")
                }
                try fsyncDir((dst as NSString).deletingLastPathComponent)
            }
            continue
        }
        let h = val as! String
        if isRegularFile(dst), let existingH = sha256File(dst), existingH == h {
            continue
        }
        if isGzip {
            guard let rs = comp?[rel].flatMap({ strictNonNegInt64($0["raw_size"]) }) else {
                throw OtaError("压缩备份缺少 raw_size 记录: \(rel)")
            }
            let gzSrc = backupGzPath(espRoot, rel, backupDirRel: plan.directory)
            _ = try gunzipAtomic(gzSrc, dst, maxBytes: rs, expectedSha: h, expectedSize: rs)
        } else {
            let src = backupSrcPath(espRoot, rel, backupDirRel: plan.directory)
            try copyFsync(src, dst)
            guard let got = sha256File(dst), got == h else {
                throw OtaError("回退写入校验失败: \(rel)")
            }
        }
    }
    let actual = try snapshot(espRoot)
    let seeds = try verifySeeds(espRoot, nil, meta)
    let files = meta["files"] as! Record
    guard currentEspPayloadsIntact(espRoot),
          NSDictionary(dictionary: files).isEqual(to: actual.filter { files[$0.0] != nil }),
          try NSDictionary(dictionary: plan.protectedFiles).isEqual(to: snapshot(espRoot, PROTECTED_CHECK)) else {
        throw OtaError("回退后启动组合或受保护文件复核失败")
    }
    try promote(espRoot, plan.directory)
    if prevVerVal != "factory" {
        var version = meta["previous_version_file"] as? Record ?? [:]
        version["version"] = prevVerVal
        version["files"] = actual
        version["initrd_sha256"] = seeds
        let rbEpoch = try strictVersionEpoch(version, context: "备份 previous_version_file")
        try writeJSONAtomic(vf, version)
        if rbEpoch > 0 {
            let restoredMs = (version["manifest_sha256"] as? String) ?? ""
            guard isHex64(restoredMs) else {
                throw OtaError("回退目标包含 version_epoch=\(rbEpoch) 但缺少有效 manifest_sha256，拒绝清除状态")
            }
            try writeState(espRoot, phase: "rolled_back", version: prevVerVal, manifestSha: restoredMs,
                           written: [], txId: binding["tx_id"], extra: ["target_epoch": rbEpoch, "backup_sha256": plan.hash])
        } else {
            try clearState(espRoot)
        }
    } else {
        if isRegularFile(vf) {
            guard unlink(vf) == 0 else {
                throw OtaError("删除 \(VERSION_FILE) 失败: \(String(cString: strerror(errno)))")
            }
            try fsyncDir((vf as NSString).deletingLastPathComponent)
        }
        try writeState(espRoot, phase: "rolled_back_factory", version: "factory", manifestSha: binding["manifest_sha256"],
                       written: [], txId: binding["tx_id"], extra: ["backup_sha256": plan.hash, "source_files": actual])
    }
    try doSync()
    return prevVerVal
}

func opCheck(_ cfg: OTAConfig, allowModifiedConfig: Bool = false, reporter: ProgressReporter?) throws -> CheckResult {
    return try UpdateLock.withLock {
        reporter?.phase(.other, "正在获取最新更新清单…")
        let m = try fetchVerifiedManifest(cfg)
        let mv = (m["version"] as? String) ?? ""
        let mEpoch = try strictVersionEpoch(m, context: "manifest")
        let mBaseOs = try strictBaseOs(m, context: "manifest")
        let ch = (m["channel"] as? String) ?? ""
        let pub = (m["published_at"] as? String) ?? ""
        let mode = (m["mode"] as? String) ?? ""
        let notes = (m["notes"] as? String) ?? ""
        let srcURL = (m["_source_url"] as? String) ?? ""

        let esp = try? findEsp(readOnly: true)
        defer { esp?.close() }

        let cur = try esp.flatMap { try installedVersionStrict($0.root) }
        var pending = false
        var modCfg = false
        var modTomlSha: String? = nil
        if let e = esp {
            let state = try readStateStrict(e.root)
            let effAllow = allowModifiedConfig || canInheritModifiedConfig(state, manifest: m)
            modCfg = try verifyVersionStateConsistency(e.root, state: state, cur: cur, allowModifiedConfig: effAllow)
            if modCfg {
                modTomlSha = try digestOf(join(e.root, TOML))
            }
            if let phase = state?["phase"] as? String, ["backing_up", "writing", "rolling_back"].contains(phase) {
                pending = true
            }
        }
        let curv = cur?["version"] as? String
        let curEpoch: Int64 = try cur.map { try strictVersionEpoch($0, context: VERSION_FILE) } ?? 0
        let curBaseOs: String? = try cur.flatMap { try strictBaseOs($0, context: VERSION_FILE) }
        var vrootOK: Bool? = nil
        if let e = esp, let reqVroot = m["required_vroot_sha256"] as? String, !reqVroot.isEmpty {
            let localVroot = join(e.root, VROOT)
            if isRegularFile(localVroot), let h = sha256File(localVroot) {
                vrootOK = (h == reqVroot)
            } else {
                vrootOK = false
            }
        }

        let freeB = esp.map { espFreeBytes($0.root) }
        log("[OK] manifest 签名验证通过（来源 \(srcURL)）")
        log("     最新版本: \(formatDisplayVersion(mv, baseOs: mBaseOs)) (\(ch))  发布时间: \(pub)")
        if esp != nil && !pending { log("     当前版本: \(formatDisplayVersion(curv, baseOs: curBaseOs))") }
        if !notes.isEmpty { log("     更新说明: \(notes)") }
        let avail = !pending && (esp != nil) && (curv == nil || compareVersionWithEpoch(mEpoch, mv, curEpoch, curv!) > 0)
        if esp == nil {
            log("[!] 未能确认本机 macos_esp，无法判断是否可安装更新。")
        } else {
            log(pending ? "[!] 存在未完成的 OTA 事务，请继续更新或回退" : (avail ? "[*] 有可用更新。" : "[*] 已是最新版本。"))
        }
        if let vc = vrootOK { log(vc ? "[OK] vroot 与本机一致" : "[!] vroot 与本机不一致（需重刷根镜像）") }

        return CheckResult(
            version: mv, versionEpoch: mEpoch, baseOs: mBaseOs, channel: ch, publishedAt: pub, mode: mode, notes: notes,
            sourceURL: srcURL, installed: curv, installedEpoch: curEpoch, installedBaseOs: curBaseOs, espRoot: esp?.root, espFreeBytes: freeB,
            recoveryPending: pending, updateAvailable: avail, vrootCompatible: vrootOK, hasBackup: esp.map { hasAnyValidBackupCandidate($0.root) } ?? false, manifest: m, modifiedConfig: modCfg, modifiedConfigTomlSha: modTomlSha
        )
    }
}

func opUpdate(_ cfg: OTAConfig, _ opt: UpdateOptions, reporter: ProgressReporter?) throws -> UpdateOutcome {
    return try UpdateLock.withLock {
        reporter?.phase(.other, "正在验证更新清单签名…")
        let m = try fetchVerifiedManifest(cfg)
        let mv = (m["version"] as? String) ?? ""
        let mEpoch = try strictVersionEpoch(m, context: "manifest")
        let mBaseOs = try strictBaseOs(m, context: "manifest")
        let mChan = (m["channel"] as? String) ?? ""
        let mSha = m["_manifest_sha256"] as? String
        if let confirmed = opt.confirmedVersion, confirmed != mv || opt.confirmedManifest != mSha {
            throw OtaError("更新清单已变化，请重新检查并确认安装版本。")
        }
        log("[OK] manifest 签名验证通过（来源 \((m["_source_url"] as? String) ?? "")）")
        if !mChan.isEmpty && !cfg.channel.isEmpty && mChan != cfg.channel {
            log("[i] 清单通道 \(mChan) 与配置通道 \(cfg.channel) 不同，跳过")
            return .skippedChannel(mChan, cfg.channel)
        }

        let esp = try findEsp(readOnly: opt.dryRun)
        defer { esp.close() }
        try verifyEspUnixnuConfinement(esp.root, requireUnixnuDir: true)

        try precheckTargetPaths(esp.root)
        var state = try readStateStrict(esp.root)
        var interrupted = false
        var needRollbackFirst = false
        if let ph = state?["phase"] as? String {
            if ph == "rolling_back" {
                needRollbackFirst = true
            } else if ph == "writing" {
                let prevTV = state?["target_version"] as? String
                let prevMS = state?["manifest_sha256"] as? String
                if prevTV == mv, let pms = prevMS, isHex64(pms), pms == mSha {
                    interrupted = true
                } else {
                    needRollbackFirst = true
                }
            }
        }

        if needRollbackFirst && !opt.dryRun {
            _ = try restoreBackup(esp.root, expectedState: state)
            state = try readStateStrict(esp.root)
            needRollbackFirst = false
        }
        let plan = needRollbackFirst ? try restorePlan(esp.root, state) : nil
        let cur = try plan == nil ? installedVersionStrict(esp.root) : nil
        var curv = cur?["version"] as? String
        var curEpoch: Int64 = try cur.map { try strictVersionEpoch($0, context: VERSION_FILE) } ?? 0
        var curBaseOs: String? = try cur.flatMap { try strictBaseOs($0, context: VERSION_FILE) }
        let dryRbWork: String?
        if let p = plan, try backupIsGzip(p.meta) {
            dryRbWork = try makeTempDir("unixnu-ota-dryrb-")
        } else {
            dryRbWork = nil
        }
        defer { if let d = dryRbWork { try? FM.removeItem(atPath: d) } }
        var tomlModified = false
        var boundTomlSha: String? = nil
        var boundTomlData: Data? = nil
        if let plan = plan {
            if let d = dryRbWork {
                try materializeGzipBackup(esp.root, meta: plan.meta, backupDirRel: plan.directory, into: d)
            }
            let rbVer = try validateBackupVersionMeta(plan.meta)
            curv = rbVer == "factory" ? nil : rbVer
            if rbVer == "factory" {
                curEpoch = 0
                curBaseOs = nil
            } else if let pvf = plan.meta["previous_version_file"] as? Record {
                curEpoch = try strictVersionEpoch(pvf, context: "备份 previous_version_file")
                curBaseOs = try strictBaseOs(pvf, context: "备份 previous_version_file")
            } else {
                curEpoch = 0
                curBaseOs = nil
            }
            log("[dry-run] 将先从 \(plan.directory) 恢复 \(rbVer)")
        } else {
            let effectiveAllow = opt.allowModifiedConfig || canInheritModifiedConfig(state, manifest: m)
            tomlModified = try verifyVersionStateConsistency(esp.root, state: state, cur: cur, allowModifiedConfig: effectiveAllow)
            if tomlModified || opt.confirmedModifiedTomlSha != nil {
                let tdata = try Data(contentsOf: URL(fileURLWithPath: join(esp.root, TOML)))
                let tsha = sha256Data(tdata)
                if let wantSha = opt.confirmedModifiedTomlSha {
                    guard tomlModified, tsha == wantSha else {
                        throw OtaError("本机 \(TOML) 在确认后发生变化，已中止更新")
                    }
                }
                if tomlModified, let c = cur {
                    if !opt.allowModifiedConfig && canInheritModifiedConfig(state, manifest: m),
                       let stFiles = state?["source_files"] as? Record,
                       (stFiles[TOML] as? String) != tsha {
                        throw OtaError("本机 \(TOML) 与已授权的 backing_up 快照摘要不一致，已中止更新")
                    }
                    _ = try effectivePrevVerForModifiedToml(esp.root, cur: c, actualTomlSha: tsha, tomlData: tdata)
                    boundTomlData = tdata
                    boundTomlSha = tsha
                    log("[!] 仅 \(TOML) 与 ota-version.json 不一致；已按 --allow-modified-config 绑定快照 \(tsha.prefix(12)) 后继续更新。")
                }
            }
        }
        func effectivePath(_ rel: String) -> String {
            if let plan = plan, (plan.meta["files"] as? Record)?[rel] != nil {
                if let d = dryRbWork { return join(d, backupRawName(rel)) }
                return backupSrcPath(esp.root, rel, backupDirRel: plan.directory)
            }
            return join(esp.root, rel)
        }
        if let c = curv, !opt.force && !interrupted {
            let cmpV = compareVersionWithEpoch(mEpoch, mv, curEpoch, c)
            let tgtLbl = mEpoch != curEpoch ? formatVersionForMsg(mEpoch, mv) : mv
            let curLbl = mEpoch != curEpoch ? formatVersionForMsg(curEpoch, c) : c
            if cmpV < 0 {
                throw OtaError("目标版本 \(tgtLbl) 低于已安装版本 \(curLbl)，默认拒绝降级（如需降级请加 --force）")
            }
            if cmpV == 0 {
                log("[*] 当前已是最新版本 \(curLbl)（最新 \(tgtLbl)），无需更新。")
                return .upToDate(c)
            }
        }
        if curv == nil && !opt.dryRun { log("[i] 未找到 ota-version.json，按首次 OTA 处理。") }

        let (tarBytes, used) = try downloadTarball(cfg, m, reporter: reporter)
        log("[OK] OTA 包下载并校验通过: \(used) (\(tarBytes.count) B)")

        let work = try makeTempDir("unixnu-ota-")
        defer { try? FM.removeItem(atPath: work) }

        reporter?.phase(.verify, "正在解压并校验文件哈希与 unixnu.toml…")
        let files = try extractAndVerify(tarBytes, m, work)
        log("[OK] 包内 \(files.count) 个文件 SHA-256 全部匹配，unixnu.toml 校验通过，未包含 scratch-data.img")

        // OTA-01: fail-closed data-persist & log-reserve check (use backup files on dry-run rollback-first)
        let curTomlPath = effectivePath(TOML)
        let curAdtPath = effectivePath("EFI/UniXNU/Payloads/kernel.macho.adt")
        guard isRegularFile(curTomlPath),
              let curTomlData = try? Data(contentsOf: URL(fileURLWithPath: curTomlPath)),
              let newTomlPath = files[TOML],
              let newTomlData = try? Data(contentsOf: URL(fileURLWithPath: newTomlPath)) else {
            throw OtaError("找不到本机当前 unixnu.toml，已中止更新")
        }
        guard let incomingAdt = files["EFI/UniXNU/Payloads/kernel.macho.adt"] else {
            throw OtaError("更新包缺少 kernel.macho.adt")
        }
        if tomlModified, let wantSha = boundTomlSha, sha256Data(curTomlData) != wantSha {
            throw OtaError("本机 \(TOML) 在兼容性校验前发生变化，已中止更新")
        }
        try checkDataStoreCompat(current: curTomlData, incoming: newTomlData, curAdtPath: isRegularFile(curAdtPath) ? curAdtPath : nil, newAdtPath: incomingAdt)

        if let newInitrd = defaultEntryInitrdPath(newTomlData) {
            if let rdErr = validateInitrdWithAdt(adtPath: incomingAdt, hasInitrd: true, initrdRel: newInitrd, rootDir: esp.root) {
                throw OtaError("OTA 包 initrd / ADT 校验失败: \(rdErr)")
            }
        }

        // OTA-06: verify GPU addon + ADT /chosen/memory-map/GpuAddon compatibility
        var effGpuForLayout: String? = nil
        if let incomingGpu = files[GPUADDON] {
            if let err = validateGpuAddonWithAdt(adtPath: incomingAdt, gpuPath: incomingGpu) { throw OtaError(err) }
            effGpuForLayout = incomingGpu
        } else {
            let local = effectivePath(GPUADDON)
            let localGpuOpt = try regularSize(local) == nil ? nil : local
            if let err = validateGpuAddonWithAdt(adtPath: incomingAdt, gpuPath: localGpuOpt) {
                throw OtaError("此更新为 public-oss 模式，本机现有 GPU addon 与新 ADT 不兼容或缺失：\(err)")
            }
            effGpuForLayout = localGpuOpt
        }

        try validateEntries(newTomlData,
            kernelPath: files["EFI/UniXNU/Payloads/kernel.macho"] ?? "",
            adtPath: incomingAdt,
            tcPath: files["EFI/UniXNU/Payloads/kernel.macho.trustcache"] ?? "",
            vrootPath: files[VROOT] ?? "",
            gpuPath: effGpuForLayout,
            espRoot: esp.root)
        let seeds = try verifySeeds(esp.root, newTomlData, m)
        // R2-08: Validate required_vroot_sha256 is non-empty 64-hex AND matches archive's kernel.macho.vroot
        guard let reqVroot = m["required_vroot_sha256"] as? String, isHex64(reqVroot) else {
            throw OtaError("manifest 缺少合法的 required_vroot_sha256")
        }
        guard let pkgVroot = files[VROOT], let pkgVrootHash = sha256File(pkgVroot), pkgVrootHash == reqVroot else {
            throw OtaError("manifest 的 required_vroot_sha256 与包内 kernel.macho.vroot 不一致")
        }
        let localVroot = effectivePath(VROOT)
        if !opt.forceVroot {
            guard isRegularFile(localVroot), let localHash = sha256File(localVroot) else {
                throw OtaError("本机缺少 kernel.macho.vroot，无法确认根镜像兼容性")
            }
            if localHash != reqVroot {
                throw OtaError("本机 vroot 与更新包不兼容（需重刷完整根镜像），已中止更新")
            }
            log("[OK] vroot 与本机一致")
        }

        let order = WHITELIST.filter { files[$0] != nil && $0 != TOML } + (files[TOML] != nil ? [TOML] : [])
        let filesMetaPre = (m["files"] as? [String: [String: Any]]) ?? [:]
        let changedFiles = order.filter { rel in
            let dst = effectivePath(rel)
            let exp = filesMetaPre[rel]?["sha256"] as? String
            return !isRegularFile(dst) || sha256File(dst) != exp
        }
        var licChanged = false
        if let licP = files[LICENSES], isRegularFile(licP), let licExp = filesMetaPre[LICENSES]?["sha256"] as? String {
            let espLic = effectivePath(LICENSES_ESP_REL)
            if !isRegularFile(espLic) || sha256File(espLic) != licExp { licChanged = true }
        }
        log("[i] 将更新 \(order.count) 个文件: " + order.joined(separator: ", "))

        // R6-23: Check same-version identical payload BEFORE full space threshold!
        let sameBaseOs = (curBaseOs.map { Array($0.utf8) } == mBaseOs.map { Array($0.utf8) })
        if changedFiles.isEmpty && !licChanged && curv == mv && curEpoch == mEpoch && sameBaseOs && !interrupted {
            log("[*] 文件已是目标版本，无需写入或轮换备份。")
            return .upToDate(mv)
        }

        var backup = BackupPlan()
        if !interrupted && !needRollbackFirst {
            guard currentEspPayloadsIntact(esp.root) else { throw OtaError("当前启动文件不完整或损坏，拒绝创建新备份") }
            backup = try planBackup(esp.root, state, m)
        }
        let freeB = espFreeBytes(esp.root) - (plan?.net ?? 0)
        log("[OK] macos_esp: \(esp.root)，剩余 \(String(format: "%.1f", Double(freeB) / 1048576.0)) MiB")
        var needBytes: Int64 = 0
        var curBackupBytes: Int64 = 0
        var maxSingle: Int64 = 0
        for rel in managed {
            let cp = effectivePath(rel)
            if let csz = try regularSize(cp) {
                curBackupBytes += csz
                if csz > maxSingle { maxSingle = csz }
            }
            if let p = files[rel] {
                guard let nsz = try regularSize(p) else { throw OtaError("待安装文件缺失: " + rel) }
                needBytes += nsz
                if nsz > maxSingle { maxSingle = nsz }
            }
        }
        if let licP = files[LICENSES] {
            guard let lsz = try regularSize(licP) else { throw OtaError("待安装许可证缺失") }
            needBytes += lsz
            if lsz > maxSingle { maxSingle = lsz }
        }
        let reqSpace = (interrupted || backup.reuse != nil)
            ? (needBytes + maxSingle + 4 * 1024 * 1024)
            : max(max(Int64(Double(needBytes) * 2.5), needBytes * 2 + 4 * 1024 * 1024), curBackupBytes + needBytes + maxSingle + 4 * 1024 * 1024)
        var oldInfo: [String: (sha: String?, size: Int64)] = [:]
        var curLiveInfo: [String: (sha: String?, size: Int64)] = [:]
        var newInfo: [String: (sha: String?, size: Int64)] = [:]
        let intrMeta: Record? = interrupted ? (try precheckBackup(esp.root)) : nil
        let intrComp = intrMeta?["compressed_files"] as? [String: Record]
        let intrFiles = intrMeta?["files"] as? Record
        let intrIsGzip = try intrMeta.map { try backupIsGzip($0) } ?? false
        func backupEntryInfo(_ rel: String) throws -> (sha: String?, size: Int64) {
            guard let rawVal = intrFiles?[rel], !(rawVal is NSNull), let h = rawVal as? String else {
                return (nil, 0)
            }
            if intrIsGzip {
                guard let rs = intrComp?[rel].flatMap({ strictNonNegInt64($0["raw_size"]) }) else {
                    throw OtaError("压缩备份缺少 raw_size 记录: \(rel)")
                }
                return (h, rs)
            }
            let bp = backupSrcPath(esp.root, rel, backupDirRel: PREV_DIR)
            guard let bsz = try regularSize(bp) else {
                throw OtaError("备份文件缺失: \(bp)")
            }
            return (h, bsz)
        }
        for rel in WHITELIST {
            let dp = effectivePath(rel)
            if isRegularFile(dp), let sz = try regularSize(dp) {
                curLiveInfo[rel] = (sha256File(dp), sz)
            } else {
                curLiveInfo[rel] = (nil, 0)
            }
            oldInfo[rel] = interrupted ? (try backupEntryInfo(rel)) : curLiveInfo[rel]!
            if let np = files[rel], let nsz = try regularSize(np) {
                newInfo[rel] = (filesMetaPre[rel]?["sha256"] as? String, nsz)
            }
        }
        let espLicPath = effectivePath(LICENSES_ESP_REL)
        let licCur: (sha: String?, size: Int64)
        if isRegularFile(espLicPath), let lsz = try regularSize(espLicPath) {
            licCur = (sha256File(espLicPath), lsz)
        } else {
            licCur = (nil, 0)
        }
        let licOld = interrupted ? (try backupEntryInfo(LICENSES_ESP_REL)) : licCur
        var licNew: (sha: String?, size: Int64)? = nil
        if let licP = files[LICENSES], let lsz = try regularSize(licP) {
            licNew = (filesMetaPre[LICENSES]?["sha256"] as? String, lsz)
        }
        let curTomlPrevSize = (try regularSize(join(esp.root, TOML_PREV))) ?? 0
        let peaks = forwardAndRollbackPeakBytes(
            order: order, oldInfo: oldInfo, newInfo: newInfo,
            curTomlPrevSize: curTomlPrevSize, oldTomlSize: oldInfo[TOML]?.size ?? 0,
            licOld: licOld, licNew: licNew,
            curInfo: interrupted ? curLiveInfo : nil,
            licCur: interrupted ? licCur : nil
        )
        let gzAllocReserve: Int64 = 256 * 1024
        let fwdNeed = max(peaks.forwardPeak, 0) + 4 * 1024 * 1024
        let rbPeakNeed: Int64 = peaks.rollbackPeak > 0 ? (peaks.rollbackPeak + 2 * 1024 * 1024 + gzAllocReserve) : 0
        let writeNeed = max(fwdNeed, rbPeakNeed)
        let tmpReclaim = needRollbackFirst ? 0 : (try abandonedTmpBytes(esp.root, remove: false))
        var disposableStaging: Int64 = 0
        if !interrupted && backup.reuse == nil && !needRollbackFirst {
            let stPath = join(esp.root, PREV_STAGING_DIR)
            var stStat = stat()
            if lstat(stPath, &stStat) == 0, (stStat.st_mode & S_IFMT) == S_IFDIR,
               !(try pathPresent(join(stPath, "ota-backup.json"))) {
                disposableStaging = dirTreeBytes(stPath)
            }
        }
        var oldReclaim: Int64 = 0
        if interrupted {
            oldReclaim = dirTreeBytes(join(esp.root, PREV_OLD_DIR))
        } else if backup.reuse == PREV_STAGING_DIR {
            let hasOld = try pathPresent(join(esp.root, PREV_OLD_DIR))
            let hasPrev = try pathPresent(join(esp.root, PREV_DIR))
            if !hasOld && hasPrev {
                oldReclaim = dirTreeBytes(join(esp.root, PREV_DIR))
            } else if hasOld && !hasPrev {
                oldReclaim = dirTreeBytes(join(esp.root, PREV_OLD_DIR))
            }
        } else if backup.reuse == PREV_DIR {
            oldReclaim = dirTreeBytes(join(esp.root, PREV_OLD_DIR))
        }
        var existingSidecarRel: String? = nil
        var existingSidecarSha: String? = nil
        if tomlModified, canInheritModifiedConfig(state, manifest: m),
           let sr = state?["modified_toml_backup"] as? String,
           let ss = state?["modified_toml_backup_sha256"] as? String,
           ss == boundTomlSha, isRegularFile(join(esp.root, sr)), sha256File(join(esp.root, sr)) == ss {
            existingSidecarRel = sr
            existingSidecarSha = ss
        }
        let sidecarReserve: Int64 = (tomlModified && existingSidecarRel == nil) ? Int64(boundTomlData?.count ?? 0) : 0
        let reqSpaceEff = reqSpace + sidecarReserve
        let fwdNeedEff = fwdNeed + sidecarReserve
        let rbPeakNeedEff: Int64 = rbPeakNeed > 0 ? (rbPeakNeed + sidecarReserve) : 0
        let writeNeedEff = max(fwdNeedEff, rbPeakNeedEff)
        var prebuiltGzip: StagedGzipBackup? = nil
        var postSidecarReclaim: Int64 = 0
        if interrupted || backup.reuse != nil {
            let retryAvail = freeB + tmpReclaim + oldReclaim
            if freeB < reqSpaceEff || retryAvail < writeNeedEff {
                let kindLabel = interrupted ? "中断续写" : "复用备份续写"
                if freeB + tmpReclaim < 2 * 1024 * 1024 || retryAvail < writeNeedEff {
                    throw OtaError("macos_esp 剩余空间不足（\(kindLabel)需至少 \(writeNeedEff / 1048576) MiB，其中正向写入峰值 \(fwdNeedEff / 1048576) MiB / 回退峰值 \(rbPeakNeedEff / 1048576) MiB；预计可用 \(retryAvail / 1048576) MiB，当前剩余 \(freeB / 1048576) MiB）")
                }
            }
        } else if freeB < reqSpaceEff {
            if !needRollbackFirst {
                let gz = try stageGzipBackupLocal(esp.root, into: join(work, "gz-backup"))
                let existingBkBytes = backup.prior.map { dirTreeBytes(join(esp.root, $0)) } ?? 0
                let stageAvail = freeB + tmpReclaim + disposableStaging
                let stageNeed = gz.totalGzBytes + gzAllocReserve + sidecarReserve + 2 * 1024 * 1024
                let writeAvail = stageAvail + existingBkBytes - (gz.totalGzBytes + gzAllocReserve + sidecarReserve)
                if stageAvail < stageNeed {
                    throw OtaError("macos_esp 剩余空间不足（未压缩备份需 \(reqSpaceEff / 1048576) MiB；启用 gzip 压缩备份暂存仍需 \(stageNeed / 1048576) MiB，预计可用 \(stageAvail / 1048576) MiB，当前剩余 \(freeB / 1048576) MiB）")
                }
                if writeAvail < writeNeed {
                    throw OtaError("macos_esp 剩余空间不足（未压缩备份需 \(reqSpaceEff / 1048576) MiB；即使启用 gzip 压缩备份（\(String(format: "%.1f", Double(gz.totalGzBytes) / 1048576.0)) MiB），正向写入/回退峰值仍需 \(writeNeed / 1048576) MiB（正向 \(fwdNeed / 1048576) MiB / 回退 \(rbPeakNeed / 1048576) MiB），预计可用 \(writeAvail / 1048576) MiB，当前剩余 \(freeB / 1048576) MiB）")
                }
                prebuiltGzip = gz
                postSidecarReclaim = existingBkBytes - (gz.totalGzBytes + gzAllocReserve)
                log("[i] 空间不足以保存未压缩备份（需 \(reqSpaceEff / 1048576) MiB），已自动切换为 gzip 压缩备份（\(String(format: "%.1f", Double(gz.totalGzBytes) / 1048576.0)) MiB，写入/回退峰值余量 \(String(format: "%.1f", Double(writeAvail - writeNeed) / 1048576.0)) MiB）")
            } else {
                throw OtaError("macos_esp 剩余空间不足（需要至少 \(reqSpaceEff / 1048576) MiB，剩余 \(freeB / 1048576) MiB；dry-run 回退优先路径未模拟 gzip 压缩回退）")
            }
        }

        if opt.dryRun {
            if interrupted {
                let dmeta: Record
                if let im = intrMeta { dmeta = im } else { dmeta = try precheckBackup(esp.root) }
                if (dmeta["target_version"] as? String) != mv {
                    throw OtaError("[dry-run] 中断续写备份 target_version 不匹配")
                }
                guard let bms = dmeta["manifest_sha256"] as? String, bms == mSha else {
                    throw OtaError("[dry-run] 中断续写备份 manifest_sha256 缺失或不匹配")
                }
                try verifyBackupMatchesState(dmeta, state: state, backupSha: try metaHash(esp.root, PREV_DIR))
            }
            log("[dry-run] 所有检查通过，未写入任何文件。")
            return .dryRunOK(mv)
        }

        let protectedBefore = try snapshot(esp.root, PROTECTED_CHECK)

        let txId: String
        if interrupted {
            var meta: Record
            if let im = intrMeta { meta = im } else { meta = try precheckBackup(esp.root) }
            if (meta["target_version"] as? String) != mv {
                throw OtaError("中断续写失败：备份 target_version 与当前事务目标版本 \(mv) 不匹配，请先回退。")
            }
            guard let bms = meta["manifest_sha256"] as? String, bms == mSha else {
                throw OtaError("中断续写失败：备份 manifest_sha256 缺失或与当前事务不匹配，请先回退。")
            }
            try verifyBackupMatchesState(meta, state: state, backupSha: try metaHash(esp.root, PREV_DIR))
            if tmpReclaim > 0 {
                _ = try abandonedTmpBytes(esp.root, remove: true)
            }
            if let existingTx = (state?["tx_id"] as? String) ?? (meta["tx_id"] as? String), !existingTx.isEmpty {
                txId = existingTx
            } else {
                txId = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
                meta["tx_id"] = txId
                try writeJSONAtomic(join(join(esp.root, PREV_DIR), "ota-backup.json"), meta)
                try fsyncDir(join(esp.root, PREV_DIR))
            }
            log("[i] 检测到上次同目标更新中断，已预检并保留原有完整备份继续写入")
        } else if let reuse = backup.reuse, let tx = state?["tx_id"] as? String {
            if tmpReclaim > 0 {
                _ = try abandonedTmpBytes(esp.root, remove: true)
            }
            txId = tx
            if tomlModified, let wantSha = boundTomlSha {
                let curTomlReuse = try Data(contentsOf: URL(fileURLWithPath: join(esp.root, TOML)))
                guard sha256Data(curTomlReuse) == wantSha else {
                    throw OtaError("本机 \(TOML) 在复用备份续写前发生变化，已中止更新")
                }
                let bakRel = try saveModifiedTomlBackup(esp.root, curVer: curv ?? "unknown",
                                                        tomlData: curTomlReuse, expectedSha: wantSha,
                                                        existingRel: existingSidecarRel, existingSha: existingSidecarSha)
                if let st = state,
                   (bakRel != (st["modified_toml_backup"] as? String) || wantSha != (st["modified_toml_backup_sha256"] as? String)) {
                    var newSt = st
                    newSt["modified_toml_backup"] = bakRel
                    newSt["modified_toml_backup_sha256"] = wantSha
                    try writeJSONAtomic(join(esp.root, STATE_FILE), newSt)
                    try fsyncDir(join(esp.root, UNIXNU))
                }
                log("[i] 已确认/补齐修改配置备份: \(bakRel)")
            }
            if reuse == PREV_STAGING_DIR { try commitStaging(esp.root) }
            log("[i] 复用已完成的当前版本完整备份")
        } else {
            if tmpReclaim > 0 {
                _ = try abandonedTmpBytes(esp.root, remove: true)
            }
            if disposableStaging > 0 {
                try? FM.removeItem(atPath: join(esp.root, PREV_STAGING_DIR))
                try fsyncDir(join(esp.root, UNIXNU))
            }
            txId = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
            reporter?.phase(.write, "正在备份当前版本…")
            var identity = try sourceIdentity(esp.root, cur)
            identity["history_sha256"] = backup.history
            if mEpoch > 0 { identity["target_epoch"] = mEpoch }
            var prevVerOverride: Record? = nil
            if tomlModified {
                guard let c = cur, let wantSha = boundTomlSha else {
                    throw OtaError("内部错误：缺少已绑定的修改配置摘要，已中止更新")
                }
                let curTomlData = try Data(contentsOf: URL(fileURLWithPath: join(esp.root, TOML)))
                let curTomlSha = sha256Data(curTomlData)
                guard curTomlSha == wantSha else {
                    throw OtaError("本机 \(TOML) 在备份前发生变化，已中止更新")
                }
                prevVerOverride = try effectivePrevVerForModifiedToml(esp.root, cur: c, actualTomlSha: wantSha, tomlData: curTomlData)
                let bakRel = try saveModifiedTomlBackup(esp.root, curVer: curv ?? "unknown",
                                                        tomlData: curTomlData, expectedSha: wantSha,
                                                        existingRel: existingSidecarRel, existingSha: existingSidecarSha)
                log("[i] 已另存/复用当前修改过的配置备份: \(bakRel)")
                identity["allow_modified_config"] = true
                identity["modified_toml_backup"] = bakRel
                identity["modified_toml_backup_sha256"] = wantSha
                if espFreeBytes(esp.root) + postSidecarReclaim < writeNeed {
                    throw OtaError("另存配置备份后 macos_esp 剩余空间不足以保证写入/回退（需 \(writeNeed / 1048576) MiB），已中止更新")
                }
            }
            try writeState(esp.root, phase: "backing_up", version: mv, manifestSha: mSha, written: [], txId: txId, extra: identity)
            try doSync()
            try promote(esp.root, backup.prior)
            _ = try createBackupAtomic(esp.root, targetVersion: mv, manifestSha: mSha, txId: txId,
                                       prebuiltGzip: prebuiltGzip, prevVerOverride: prevVerOverride)
        }
        let source = try precheckBackup(esp.root)
        let committedBkSha = try metaHash(esp.root, PREV_DIR)
        try verifyBackupMatchesState(source, state: ["tx_id": txId, "target_version": mv, "manifest_sha256": mSha ?? ""], backupSha: committedBkSha)
        if !interrupted {
            let postState = try readStateStrict(esp.root)
            let postAllow = tomlModified || canInheritModifiedConfig(postState, manifest: m)
            try verifyVersionStateConsistency(esp.root, state: postState, cur: installedVersionStrict(esp.root), allowModifiedConfig: postAllow)
            guard try liveMatchesBackupFiles(esp.root, source, allowModifiedConfig: postAllow) else { throw OtaError("备份提交期间来源文件发生变化，已保留所有备份") }
        }
        _ = try verifySeeds(esp.root, newTomlData, m)
        var written: [String] = []
        var writeExtra: [String: Any] = ["backup_sha256": committedBkSha]
        if mEpoch > 0 { writeExtra["target_epoch"] = mEpoch }
        try writeState(esp.root, phase: "writing", version: mv, manifestSha: mSha, written: written, txId: txId, extra: writeExtra)

        try doSync()
        let filesMeta = filesMetaPre
        do {
            let old = join(esp.root, PREV_OLD_DIR)
            if FM.fileExists(atPath: old) {
                try FM.removeItem(atPath: old)
                try fsyncDir(join(esp.root, UNIXNU))
            }
            if try backupIsGzip(source) {
                guard let tComp = (source["compressed_files"] as? [String: Record])?[TOML],
                      let tRaw = strictNonNegInt64(tComp["raw_size"]),
                      let tSha = (source["files"] as? Record)?[TOML] as? String else {
                    throw OtaError("压缩备份缺少 unixnu.toml 压缩元数据")
                }
                _ = try gunzipAtomic(backupGzPath(esp.root, TOML), join(esp.root, TOML_PREV),
                                     maxBytes: tRaw, expectedSha: tSha, expectedSize: tRaw)
            } else {
                try copyFsync(backupSrcPath(esp.root, TOML), join(esp.root, TOML_PREV))
            }
            var verFiles = source["files"] as! Record
            for rel in order {
                guard let src = files[rel] else { continue }
                let dst = join(esp.root, rel)
                try copyFsync(src, dst)
                if let exp = filesMeta[rel]?["sha256"] as? String {
                    guard let got = sha256File(dst), got == exp else {
                        throw OtaError("写入后校验失败: \(rel)")
                    }
                    verFiles[rel] = exp
                }
                written.append(rel)
                try writeState(esp.root, phase: "writing", version: mv, manifestSha: mSha, written: written, txId: txId, extra: writeExtra)
                log("[OK] 已写入 \(rel)")
                reporter?.phase(.write, "已写入 \((rel as NSString).lastPathComponent)")

            }

            if let lic = files[LICENSES] {
                let licDst = join(esp.root, LICENSES_ESP_REL)
                try copyFsync(lic, licDst)
                if let licExp = filesMeta[LICENSES]?["sha256"] as? String {
                    guard let gotLic = sha256File(licDst), gotLic == licExp else {
                        throw OtaError("写入后校验失败: \(LICENSES_ESP_REL)")
                    }
                    verFiles[LICENSES_ESP_REL] = licExp
                }
            }

            guard currentEspPayloadsIntact(esp.root),
                  try NSDictionary(dictionary: verFiles).isEqual(to: snapshot(esp.root)),
                  try seedHashes(esp.root) == seeds,
                  try NSDictionary(dictionary: protectedBefore).isEqual(to: snapshot(esp.root, PROTECTED_CHECK)) else {
                throw OtaError("安装后启动组合或受保护文件复核失败")
            }
            var verObj: Record = [
                "initrd_sha256": seeds,
                "previous_version": try validateBackupVersionMeta(source),
                "version": mv,
                "channel": mChan,
                "mode": (m["mode"] as? String) ?? "",
                "installed_at": nowISO(),
                "manifest_sha256": mSha ?? "",
                "files": verFiles,
            ]
            if mEpoch > 0 { verObj["version_epoch"] = mEpoch }
            if let b = mBaseOs, !b.isEmpty { verObj["base_os"] = b }
            try writeJSONAtomic(join(esp.root, VERSION_FILE), verObj)
            try writeState(esp.root, phase: "complete", version: mv, manifestSha: mSha, written: written, txId: txId, extra: writeExtra)
            try doSync()
            if try !NSDictionary(dictionary: protectedBefore).isEqual(to: snapshot(esp.root, PROTECTED_CHECK)) {
                throw OtaError("内部错误：受保护文件发生变化")
            }
            log("[OK] 已安装 \(mv)，所有写入文件校验通过；scratch-data.img 与 sharky-boot.cfg 未改动。")
            reporter?.phase(.other, "更新完成: \(mv)")
            return .installed(mv)
        } catch let writeErr {
            log("[!] 写入失败: \(writeErr) —— 正在自动恢复备份")
            do {
                let expSt: [String: Any] = ["phase": "writing", "target_version": mv, "manifest_sha256": mSha ?? "", "tx_id": txId, "backup_sha256": committedBkSha]
                _ = try restoreBackup(esp.root, expectedState: expSt)
            } catch let rbErr {
                throw OtaError("更新写入失败（\(writeErr)），且自动回滚也失败（\(rbErr)）！请勿重启并联系支持")
            }
            throw OtaError("更新写入失败，已自动恢复到更新前的文件: \(writeErr)")
        }
    }
}

func opRollback() throws -> String {
    return try UpdateLock.withLock {
        let esp = try findEsp(readOnly: false, forRollback: true)
        defer { esp.close() }
        try verifyEspUnixnuConfinement(esp.root, requireUnixnuDir: true)
        let ver = try restoreBackup(esp.root, expectedState: readStateStrict(esp.root))
        log("[OK] 已回退到上一版本: \(ver)")
        return ver
    }
}

func notifyDialog(_ title: String, _ message: String, _ buttons: [String], default defBtn: String) -> String {
    let q = String(UnicodeScalar(34))
    let bs = String(UnicodeScalar(92))
    let esc = { (s: String) -> String in s.replacingOccurrences(of: bs, with: bs + bs).replacingOccurrences(of: q, with: bs + q) }
    let btns = buttons.map { q + esc($0) + q }.joined(separator: ", ")
    let script = "button returned of (display dialog " + q + esc(message) + q + " with title " + q + esc(title) + q + " buttons {" + btns + "} default button " + q + esc(defBtn) + q + ")"
    let r = runProc("/usr/bin/osascript", ["-e", script])
    return r.code == 0 ? (String(data: r.out, encoding: .utf8) ?? defBtn).trimmingCharacters(in: .whitespacesAndNewlines) : defBtn
}

func requestReboot() {
    let q = String(UnicodeScalar(34))
    _ = runProc("/usr/bin/osascript", ["-e", "tell application " + q + "System Events" + q + " to restart"])
}
