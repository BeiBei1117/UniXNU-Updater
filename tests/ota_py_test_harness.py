#!/usr/bin/env python3
"""
Test-only harness for client/unixnu-ota.py.
Keeps all test hooks (--esp-dir, diskutil mock, fault injection, lock override,
mocked diskutil list in diagnose) physically outside the production client script.
NEVER calls real /usr/sbin/diskutil.
"""
from __future__ import annotations

import importlib.util
import os
import sys

CLIENT_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "client", "unixnu-ota.py"))


def _load_client():
    spec = importlib.util.spec_from_file_location("unixnu_ota_client", CLIENT_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _install_hooks(mod, esp_dir):
    import base64
    import json
    import socket
    import subprocess

    if os.environ.get("OTA_HTTP_FDS"):
        descriptors = iter(map(int, os.environ["OTA_HTTP_FDS"].split(",")))

        class LocalConnection(socket.socket):
            def setsockopt(self, level, option, *args):
                if (level, option) != (socket.IPPROTO_TCP, socket.TCP_NODELAY):
                    super().setsockopt(level, option, *args)

        def connect(address, timeout=None, *args, **kwargs):
            if address[0] != "127.0.0.1":
                raise OSError("offline fixture")
            connection = LocalConnection(fileno=next(descriptors))
            connection.settimeout(timeout)
            return connection

        socket.create_connection = connect

    if "OTA_SHARED_DIR" in os.environ:
        assert mod.SHARED_LOCK_DIR == "/tmp/unixnu-ota-lock"
        mod.SHARED_LOCK_DIR = os.environ["OTA_SHARED_DIR"]
    if os.environ.get("UNIXNU_OTA_LOCK_FILE"):
        _lp = os.environ["UNIXNU_OTA_LOCK_FILE"]
        _OrigLock = mod.UpdateLock
        class _TestUpdateLock(_OrigLock):
            def __init__(self, path=None):
                super().__init__(path or _lp)
        mod.UpdateLock = _TestUpdateLock

    # Only replace the command provider. Production code still classifies
    # native devices, resolves parents, verifies mounts and cleans up.
    mounted = set()
    responses = json.loads(os.environ.get("OTA_DEVICE_RESPONSES", "{}"))
    real_run = subprocess.run

    def command(argv, *args, **kwargs):
        name = os.path.basename(argv[0])
        if name in ("launchctl", "osascript", "reboot", "shutdown"):
            os._exit(95)
        if name in ("mount", "df", "sync"):
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        if name not in ("diskutil", "ioreg"):
            return real_run(argv, *args, **kwargs)
        if name == "diskutil" and argv[1:] == ["list"]:
            return subprocess.CompletedProcess(argv, 0, b"testing harness", b"")
        dev = argv[-1]
        if argv[1] in ("mount", "unmount"):
            if argv[1] == "mount":
                mounted.add(dev)
                path = os.environ.get("UNIXNU_OTA_MOUNT_LOG")
                if path:
                    with open(path, "a", encoding="utf-8") as log:
                        log.write("mount readOnly=%s forRollback=%s dev=%s\n" %
                                  (str("readOnly" in argv).lower(), str("rollback" in sys.argv).lower(), dev))
            else:
                mounted.discard(dev)
                path = os.environ.get("UNIXNU_OTA_MOUNT_LOG")
                if path:
                    with open(path, "a", encoding="utf-8") as log:
                        log.write("unmount dev=%s\n" % dev)
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        key = "ioreg" if name == "ioreg" else "list" if argv[1] == "list" else "mounted:" + dev if dev in mounted else dev
        return subprocess.CompletedProcess(argv, int(key not in responses), base64.b64decode(responses.get(key, "")), b"")

    subprocess.run = command
    if esp_dir:
        def find_esp(*args, **kwargs):
            root = os.path.abspath(esp_dir)
            if not mod._is_reg_file(os.path.join(root, mod.TOML)):
                raise mod.OtaError("缺少 unixnu.toml")
            return mod.Esp(root, simulated=True)
        mod.find_esp = find_esp

    orig_free = mod._esp_free_bytes
    def _mock_free(root):
        v = os.environ.get("UNIXNU_OTA_TEST_FREE_BYTES")
        return int(v) if v is not None else orig_free(root)
    mod._esp_free_bytes = _mock_free

    def _mock_swap(stage):
        if os.environ.get("UNIXNU_OTA_TEST_FAIL_BACKUP_SWAP") == stage:
            mod.do_sync()
            os._exit(98)
    mod._backup_swap_hook = _mock_swap

    def _mock_write(when, idx, rel):
        if when == "before":
            fw = os.environ.get("UNIXNU_OTA_TEST_FAIL_WRITE") or ""
            if fw and (fw == rel or fw == os.path.basename(rel) or fw == str(idx)):
                raise mod.OtaError("模拟写入失败: %s" % rel)
        elif when == "after":
            fa = os.environ.get("UNIXNU_OTA_TEST_FAIL_AFTER") or os.environ.get("UNIXNU_OTA_TEST_FAIL_AFTER_WRITE") or ""
            if fa and (fa == str(idx) or fa == rel or fa == os.path.basename(rel)):
                if os.environ.get("UNIXNU_OTA_TEST_FAIL_RESTORE") == "1":
                    raise mod.OtaError("模拟写入失败（after step %d）" % idx)
                mod.do_sync()
                os._exit(99)
    mod._write_step_hook = _mock_write

    def _mock_restore(when, rel):
        if when == "after" and os.environ.get("OTA_RESTORE_AFTER") == rel:
            os._exit(97)
        fr = os.environ.get("UNIXNU_OTA_TEST_FAIL_RESTORE") or ""
        if when == "start" and fr == "1":
            raise mod.OtaError("模拟回滚失败（UNIXNU_OTA_TEST_FAIL_RESTORE）")
        if when == "file" and fr and (fr == rel or fr == os.path.basename(rel)):
            raise mod.OtaError("模拟回退写入失败: %s" % rel)
    mod._restore_step_hook = _mock_restore


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    esp_dir = None
    cleaned = []
    i = 0
    while i < len(args):
        if args[i] == "--esp-dir":
            if i + 1 >= len(args):
                sys.stderr.write("--esp-dir requires a value\n")
                return 2
            esp_dir = args[i + 1]
            i += 2
            continue
        if args[i] == "--test-hooks":
            i += 1
            continue
        cleaned.append(args[i])
        i += 1
    mod = _load_client()
    _install_hooks(mod, esp_dir)
    return mod.main(cleaned)


if __name__ == "__main__":
    sys.exit(main())
