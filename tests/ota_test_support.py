"""Isolated HTTP, device and publisher fixtures shared by both suites."""
import base64
import http.server
import itertools
import json
import os
from pathlib import Path
import plistlib
import re
import socket
import subprocess
import tempfile
import threading

_handlers = {}
_ports = itertools.count(31000)


def listen(server, handler):
    try:
        server.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    except PermissionError:
        # Restricted runners can still exercise HTTP requests and redirects on
        # connected local descriptors, without listening on a TCP port.
        server.httpd = None
        server.port = next(_ports)
        _handlers[server.port] = handler
    else:
        server.port = server.httpd.server_address[1]
        server.thread = threading.Thread(target=server.httpd.serve_forever, daemon=True)
        server.thread.start()


def stop(server):
    if server.httpd:
        server.httpd.shutdown()
        server.httpd.server_close()
    else:
        _handlers.pop(server.port, None)


def _serve(sock):
    with sock:
        sock.settimeout(30)
        header = sock.recv(65536, socket.MSG_PEEK)
        if not header:
            return
        host = re.search(br"(?im)^Host: 127\.0\.0\.1:(\d+)\r?$", header)
        if host:
            _handlers[int(host[1])](sock, ("127.0.0.1", 1), None)


def _device_responses(env):
    fixture = Path(env.get("UNIXNU_OTA_DISKUTIL_MOCK", ""))
    disks = json.loads(fixture.read_bytes())["disks"] if fixture.is_file() else []
    data, native, identifiers = {}, [], []
    for disk in disks:
        parent = disk.get("DeviceIdentifier", disk.get("dev"))
        for row in [disk] + disk.get("Partitions", []):
            dev = row.get("DeviceIdentifier", row.get("dev"))
            identifiers.append(dev)
            info = dict(row, DeviceIdentifier=dev)
            if row is not disk:
                info["ParentWholeDisk"] = parent
            elif "Partitions" in disk:
                info["Whole"] = True
            if row.get("IOServiceClass") == "NativeUfsEsp":
                native.append({"IOObjectClass": "NativeUfsEsp", "BSD Name": dev})
            data[dev] = info
            mp = row.get("MountPoint") or row.get("UnmountedPath")
            if mp:
                data[mp] = data["mounted:" + dev] = dict(info, MountPoint=mp)
            # Optional post-mount view (e.g. FilesystemType that only appears once mounted).
            if "MountedOverrides" in row:
                mounted_info = dict(data.get("mounted:" + dev, info), **row["MountedOverrides"])
                data["mounted:" + dev] = mounted_info
                mmp = mounted_info.get("MountPoint")
                if mmp:
                    data[mmp] = dict(mounted_info)
    data["list"] = {"AllDisks": identifiers}
    responses = {k: base64.b64encode(plistlib.dumps(v)).decode() for k, v in data.items()}
    io = env.get("UNIXNU_OTA_IOREG_MOCK")
    responses["ioreg"] = base64.b64encode(Path(io).read_bytes() if io else plistlib.dumps(native)).decode()
    env["OTA_DEVICE_RESPONSES"] = json.dumps(responses)


def run(cmd, env, cwd=None):
    if len(cmd) >= 3 and cmd[1].endswith("ota-publish.py") and cmd[2] == "pack":
        with tempfile.TemporaryDirectory() as tmp:
            for rel in ("UniXNU/LICENSE", "UniXNU-sheng/LICENSE", "UniXNU-sheng/drivers/ShengUfs/LICENSE"):
                target = Path(tmp, rel)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(("BSD 2-Clause License" if "ShengUfs" in rel else "BSD-2-Clause-Patent") + "\nFixture license for " + rel + "\n")
            return subprocess.run(cmd + ["--license-root", tmp], env=env, cwd=cwd, timeout=45,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    is_client = "ota_py_test_harness.py" in " ".join(cmd[:2]) or cmd[0].endswith("unixnu-ota-test-bin")
    if is_client:
        _device_responses(env)
    pairs = [socket.socketpair() for _ in range(12)] if is_client and _handlers else []
    threads = []
    try:
        fds = [client.fileno() for client, _ in pairs]
        if pairs:
            env["OTA_HTTP_FDS"] = ",".join(map(str, fds))
            for _, server in pairs:
                thread = threading.Thread(target=_serve, args=(server,), daemon=True)
                thread.start()
                threads.append(thread)
        return subprocess.run(cmd, env=env, cwd=cwd, timeout=45, pass_fds=fds,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    finally:
        for client, _ in pairs:
            client.close()
        for thread in threads:
            thread.join(timeout=2)


def swift_sources(sources, folder):
    """Instrument private copies only. Fail the build if any injection point moves."""
    paths = []
    for src in map(Path, sources):
        text = src.read_text()

        def replace(old, new):
            nonlocal text
            assert text.count(old) == 1, old
            text = text.replace(old, new)

        def after(anchor, code):
            replace(anchor, anchor + "\n" + code)

        if src.name == "Core.swift":
            replace('let SHARED_LOCK_DIR = "/tmp/unixnu-ota-lock"',
                    'let SHARED_LOCK_DIR = ProcessInfo.processInfo.environment["OTA_SHARED_DIR"]!')
            after('private static func lockPath() throws -> String {',
                  '        if let path = fixture("UNIXNU_OTA_LOCK_FILE") { return path }')
            after('timeout: Double = 600) -> ProcResult {',
                  '    if let r = fixtureCommand(exe, args) { return r }')
            after('let sc = URLSessionConfiguration.ephemeral',
                  '        if fixture("OTA_HTTP_FDS") != nil { sc.protocolClasses = [LocalHTTP.self] }')
            replace("let HOME = NSHomeDirectory()", 'let HOME = fixture("HOME")!')
        elif src.name == "CLI.swift":
            after('            var o = UpdateOptions()', '            o.confirmedVersion = fixture("OTA_CONFIRMED_VERSION")\n            o.confirmedManifest = fixture("OTA_CONFIRMED_MANIFEST")')
        elif src.name == "Engine.swift":
            after('func findEsp(readOnly: Bool = false, forRollback: Bool = false) throws -> Esp {',
                  '''    if let root = fixture("OTA_ESP_ROOT") {
        guard isRegularFile(join(root, TOML)) else { throw OtaError("缺少 unixnu.toml") }
        return Esp(root)
    }''')
        elif src.name == "Update.swift":
            after('func notifyDialog(_ title: String, _ message: String, _ buttons: [String], default defBtn: String) -> String {',
                  '    if fixture("UNIXNU_OTA_NO_GUI") == "1" { return defBtn }')
            after('private func espFreeBytes(_ root: String) -> Int64 {',
                  '    if let n = fixture("UNIXNU_OTA_TEST_FREE_BYTES").flatMap(Int64.init) { return n }')
            replace('            try promote(esp.root, backup.prior)', '            swapFault("before_staging")\n            try promote(esp.root, backup.prior)')
            after('        let filesMeta = filesMetaPre', '        swapFault("after_writing")')
            after('try commitStaging(espRoot)', '    swapFault("after_commit")')
            replace('    try commitStaging(espRoot)', '    swapFault("after_staging")\n    try commitStaging(espRoot)')
            replace('    }\n    guard rename(join(root, PREV_STAGING_DIR), prev)',
                    '        swapFault("after_old")\n    }\n    guard rename(join(root, PREV_STAGING_DIR), prev)')
            after('written.append(rel)', '                let step = written.count')
            after('reporter?.phase(.write, "已写入 \\((rel as NSString).lastPathComponent)")',
                  '                try writeFault(step, rel)')
            replace('            guard currentEspPayloadsIntact(esp.root),',
                    '            try writeFault(8, LICENSES)\n            guard currentEspPayloadsIntact(esp.root),')
            replace('            try writeState(esp.root, phase: "complete",',
                    '            try writeFault(9, VERSION_FILE)\n            try writeState(esp.root, phase: "complete",')
            after('phase: "complete", version: mv, manifestSha: mSha, written: written, txId: txId, extra: writeExtra)',
                  '            try writeFault(10, STATE_FILE)')
            after('let plan = try restorePlan(espRoot, expectedState, reclaimTmps: true)',
                  '    if fixture("UNIXNU_OTA_TEST_FAIL_RESTORE") == "1" { throw OtaError("模拟回滚失败") }')
            after('for (rel, val) in plan.ordered {',
                  '''        if fixture("UNIXNU_OTA_TEST_FAIL_RESTORE") == rel { throw OtaError("模拟回退写入失败") }
        defer { restoreFault(rel) }''')
        dst = Path(folder, src.name)
        dst.write_text(text)
        paths.append(str(dst))
    return paths + [str(Path(__file__).with_name("OtaFixtures.swift"))]
