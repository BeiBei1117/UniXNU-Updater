import Foundation

func fixture(_ key: String) -> String? {
    guard let v = ProcessInfo.processInfo.environment[key], !v.isEmpty else { return nil }
    return v
}

func swapFault(_ stage: String) {
    if fixture("UNIXNU_OTA_TEST_FAIL_BACKUP_SWAP") == stage { _exit(98) }
}

func writeFault(_ step: Int, _ rel: String) throws {
    if let v = fixture("UNIXNU_OTA_TEST_FAIL_AFTER"), [String(step), rel, (rel as NSString).lastPathComponent].contains(v) {
        if fixture("UNIXNU_OTA_TEST_FAIL_RESTORE") == "1" { throw OtaError("模拟写入失败") }
        _exit(99)
    }
}

func restoreFault(_ rel: String) {
    if fixture("OTA_RESTORE_AFTER") == rel { _exit(97) }
}

private var mounted = Set<String>()
func fixtureCommand(_ exe: String, _ args: [String]) -> ProcResult? {
    let command = (exe as NSString).lastPathComponent
    let ok = ProcResult(code: 0, out: Data(), err: Data())
    if ["launchctl", "osascript", "shutdown", "reboot"].contains(command) { _exit(95) }
    if ["sync", "df", "mount"].contains(command) { return ok }
    guard ["diskutil", "ioreg"].contains(command) else { return nil }
    let responses = try! JSONDecoder().decode([String: String].self, from: Data(fixture("OTA_DEVICE_RESPONSES")!.utf8))
    let dev = args.last ?? ""
    if args.first == "mount" {
        mounted.insert(dev)
        if let path = fixture("UNIXNU_OTA_MOUNT_LOG") {
            let line = "mount readOnly=\(args.contains("readOnly")) forRollback=\(CommandLine.arguments.contains("--rollback")) dev=\(dev)\n"
            let old = (try? String(contentsOfFile: path)) ?? ""
            try! (old + line).write(toFile: path, atomically: true, encoding: .utf8)
        }
        return ok
    }
    if args.first == "unmount" {
        mounted.remove(dev)
        if let path = fixture("UNIXNU_OTA_MOUNT_LOG") {
            let old = (try? String(contentsOfFile: path)) ?? ""
            try! (old + "unmount dev=\(dev)\n").write(toFile: path, atomically: true, encoding: .utf8)
        }
        return ok
    }
    let key = command == "ioreg" ? command : args.first == "list" ? "list" : mounted.contains(dev) ? "mounted:" + dev : dev
    guard let data = responses[key].flatMap({ Data(base64Encoded: $0) }) else {
        return ProcResult(code: 1, out: Data(), err: Data())
    }
    return ProcResult(code: 0, out: data, err: Data())
}

// URLSession still constructs the request and dispatches redirect decisions to its delegate.
final class LocalHTTP: URLProtocol {
    private static var descriptors = fixture("OTA_HTTP_FDS")!.split(separator: ",").map { Int32($0)! }
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}
    override func startLoading() {
        guard let url = request.url, url.host == "127.0.0.1", let port = url.port, !Self.descriptors.isEmpty else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost))
            return
        }
        let file = FileHandle(fileDescriptor: Self.descriptors.removeFirst(), closeOnDealloc: true)
        var raw = "GET \(url.path) HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n"
        for (k, v) in request.allHTTPHeaderFields ?? [:] where k.lowercased() != "host" { raw += "\(k): \(v)\r\n" }
        file.write(Data((raw + "\r\n").utf8))
        let response = file.readDataToEndOfFile()
        guard let end = response.range(of: Data("\r\n\r\n".utf8)) else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        let lines = String(decoding: response[..<end.lowerBound], as: UTF8.self).components(separatedBy: "\r\n")
        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            let fields = line.components(separatedBy: ": ")
            if fields.count == 2 { headers[fields[0]] = fields[1] }
        }
        let status = Int(lines[0].split(separator: " ")[1])!
        let http = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.0", headerFields: headers)!
        if let location = headers["Location"], let target = URL(string: location, relativeTo: url) {
            var next = request
            next.url = target
            client?.urlProtocol(self, wasRedirectedTo: next, redirectResponse: http)
        } else {
            client?.urlProtocol(self, didReceive: http, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: response.subdata(in: end.upperBound..<response.count))
            client?.urlProtocolDidFinishLoading(self)
        }
    }
}
