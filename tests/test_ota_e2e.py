#!/usr/bin/env python3
"""End-to-end tests for the UniXNU sheng macOS OTA system.

Uses a synthetic stage by default (or OTA_TEST_STAGE) with a simulated macos_esp,
a local Python HTTP server, and native ssh-keygen. Never touches a tablet.
Run:  python3 tests/test_ota_e2e.py
"""
from __future__ import annotations

import hashlib
import http.server
import io
import json
import os
import plistlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
from pathlib import Path
import unittest
import ota_test_support as fixtures
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PUB = os.path.join(ROOT, "publisher", "ota-publish.py")
CLI = os.path.join(ROOT, "tests", "ota_py_test_harness.py")
STAGE = os.environ.get("OTA_TEST_STAGE", "")
PY = sys.executable

WHITELIST = [
    "EFI/UniXNU/Payloads/kernel.macho",
    "EFI/UniXNU/Payloads/kernel.macho.adt",
    "EFI/UniXNU/Payloads/kernel.macho.trustcache",
    "EFI/UniXNU/Payloads/kernel.macho.vroot",
    "EFI/UniXNU/Payloads/kernel.macho.crypto-hmac.json",
    "EFI/UniXNU/Payloads/kernel.macho.gpuaddon",
    "EFI/UniXNU/unixnu.toml",
]
PROTECTED = ["EFI/UniXNU/Payloads/scratch-data.img", "sharky-boot.cfg"]


def build_minimal_adt(include_gpu_addon=True, include_trustcache=True, include_root_policies=True, extra_prop=None):
    def prop(name, val):
        nb = (name.encode("ascii") + b"\x00").ljust(32, b"\x00")
        pad = (-len(val)) & 3
        return nb + len(val).to_bytes(4, "little") + val + (b"\x00" * pad)
    mm_props = [prop("name", b"memory-map\x00")]
    if include_gpu_addon:
        mm_props.append(prop("GpuAddon", b"\x00" * 16))
    if include_trustcache:
        mm_props.append(prop("TrustCache", b"\x00" * 16))
    if include_root_policies:
        mm_props.append(prop("RootPolicies", b"\x00" * 16))
    mm_node = len(mm_props).to_bytes(4, "little") + (0).to_bytes(4, "little") + b"".join(mm_props)
    ch_props = [prop("name", b"chosen\x00")]
    if extra_prop:
        ch_props.append(prop(extra_prop[0], extra_prop[1]))
    ch_node = len(ch_props).to_bytes(4, "little") + (1).to_bytes(4, "little") + b"".join(ch_props) + mm_node
    return (1).to_bytes(4, "little") + (1).to_bytes(4, "little") + prop("name", b"device-tree\x00") + ch_node



def make_valid_kernel_macho(tag: bytes) -> bytes:
    """Build a minimal valid ARM64 Mach-O 64-bit kernel satisfying EFI DarwinBoot.c ParseKernelHeader (lines 149-206)."""
    vmaddr = 0xFFFFFE0007004000
    vmsize = 0x4000
    entry = vmaddr + 0x200
    # LC_SEGMENT_64 (72 bytes, 0 sections): cmd=0x19, cmdsize=72, segname=__TEXT, vmaddr, vmsize, fileoff=0, filesize=vmsize, maxprot=5, initprot=5, nsects=0, flags=0
    seg = (
        (0x19).to_bytes(4, "little")
        + (72).to_bytes(4, "little")
        + b"__TEXT".ljust(16, bytes([0]))
        + vmaddr.to_bytes(8, "little")
        + vmsize.to_bytes(8, "little")
        + (0).to_bytes(8, "little")
        + vmsize.to_bytes(8, "little")
        + (5).to_bytes(4, "little")
        + (5).to_bytes(4, "little")
        + (0).to_bytes(4, "little")
        + (0).to_bytes(4, "little")
    )
    # LC_UNIXTHREAD (288 bytes): cmd=5, cmdsize=288, flavor=6 (ARM_THREAD_STATE64), count=68, entry at +272
    thr = (
        (5).to_bytes(4, "little")
        + (288).to_bytes(4, "little")
        + (6).to_bytes(4, "little")
        + (68).to_bytes(4, "little")
        + bytes(256)
        + entry.to_bytes(8, "little")
        + bytes(8)
    )
    cmds = seg + thr
    hdr = (
        (0xFEEDFACF).to_bytes(4, "little")
        + (0x0100000C).to_bytes(4, "little")
        + (0).to_bytes(4, "little")
        + (2).to_bytes(4, "little")
        + (2).to_bytes(4, "little")
        + len(cmds).to_bytes(4, "little")
        + (0).to_bytes(4, "little")
        + (0).to_bytes(4, "little")
    )
    body = hdr + cmds + (tag * 64)
    return body.ljust(vmsize, bytes([0]))[:vmsize]


def make_valid_trustcache(tag: bytes) -> bytes:
    """Build a minimal valid v2 TrustCache satisfying EFI DarwinBoot.c:432-458 ValidTrustCaches()."""
    import hashlib as _hl
    uuid16 = _hl.sha256(b"tc-uuid:" + tag).digest()[:16]
    h1 = _hl.sha256(b"tc-e1:" + tag).digest()[:20]
    h2 = _hl.sha256(b"tc-e2:" + tag).digest()[:20]
    if h1 == h2:
        h2 = bytes([h2[0] ^ 1]) + h2[1:]
    if h1 > h2:
        h1, h2 = h2, h1
    e1 = h1 + bytes([1, 0, 0, 0])
    e2 = h2 + bytes([2, 0, 0, 0])
    tc_body = (2).to_bytes(4, "little") + uuid16 + (2).to_bytes(4, "little") + e1 + e2
    return (1).to_bytes(4, "little") + (8).to_bytes(4, "little") + tc_body


def make_vroot(payload):
    total = 32 + len(payload)
    return b"VROOTB01" + (1).to_bytes(8, "little") + (1).to_bytes(8, "little") + total.to_bytes(8, "little") + payload

def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def snapshot(root):
    out = {}
    for dp, dns, fns in os.walk(root):
        for fn in fns:
            p = os.path.join(dp, fn)
            out[os.path.relpath(p, root)] = sha(p)
    return out


def run(cmd, env=None, cwd=None):
    e = dict(os.environ)
    for k in list(e.keys()):
        if k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY") or k.startswith("UNIXNU_OTA_"):
            e.pop(k, None)
    e["UNIXNU_OTA_NO_GUI"] = "1"
    if env:
        e.update(env)
    return fixtures.run(cmd, e, cwd=cwd)


class Server:
    def __init__(self, directory, token=None):
        self.directory = directory
        self.token = token
        self.seen_auth = []
        outer = self

        class H(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *a, **kw):
                super().__init__(*a, directory=outer.directory, **kw)

            def log_message(self, *a):
                pass

            def do_GET(self):
                if outer.token is not None:
                    auth = self.headers.get("Authorization")
                    outer.seen_auth.append(auth)
                    if auth != "Bearer " + outer.token:
                        self.send_response(401)
                        self.end_headers()
                        return
                return super().do_GET()

        fixtures.listen(self, H)

    @property
    def url(self):
        return "http://127.0.0.1:%d" % self.port

    def stop(self):
        fixtures.stop(self)


class OtaE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="ota-e2e-")
        if os.environ.get("OTA_TEST_USE_SYNTHETIC") == "1" or not os.path.isdir(STAGE):
            cls.stage_dir = os.path.join(cls.tmp, "synthetic-stage")
            pdir = os.path.join(cls.stage_dir, "EFI/UniXNU/Payloads")
            os.makedirs(pdir, exist_ok=True)
            for fn, content in [
                ("kernel.macho", make_valid_kernel_macho(b"MH_KERNEL_BASE_V1")),
                ("kernel.macho.adt", build_minimal_adt(include_gpu_addon=True)),
                ("kernel.macho.trustcache", make_valid_trustcache(b"TC_BASE_V1")),
                ("kernel.macho.vroot", make_vroot(b"VROOT_FIXED_SEED_12345" * 128)),
                ("kernel.macho.crypto-hmac.json", b'{"hmac":"base-v1"}\n'),
                ("kernel.macho.gpuaddon", b"NGPUADD2" + (0).to_bytes(8, "little") + (24 + len(b"GPUADDON_WITH_libCoreFP_MARKER" * 64)).to_bytes(8, "little") + b"GPUADDON_WITH_libCoreFP_MARKER" * 64),
                ("scratch-data.img", b"USER_DATA_PROTECTED" * 256),
            ]:
                with open(os.path.join(pdir, fn), "wb") as fh:
                    fh.write(content)
            with open(os.path.join(cls.stage_dir, "sharky-boot.cfg"), "wb") as fh:
                fh.write(b"default=macos\n")
            with open(os.path.join(cls.stage_dir, "EFI/UniXNU/unixnu.toml"), "w", encoding="utf-8") as fh:
                fh.write(
                    'version = 1\n[boot]\ntimeout = 3\ndefault = "xnu"\n\n'
                    '[[entry]]\nid = "xnu"\ntitle = "Boot"\ntype = "xnu"\n'
                    'path = "Payloads/kernel.macho"\nargs = "data-persist=2 log-reserve=1024 owner-vg-vfs=1 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa fingerprint=1"\n'
                    '[[entry]]\nid = "install"\ntitle = "Install and boot"\n'
                    'confirm = "ERASE all user data?"\n'
                    'confirm_titles = ["Erase, skip Hello", "Erase, show Hello"]\n'
                    'confirm_args = ["data-reset=1", "data-reset=2"]\n'
                    'type = "xnu"\npath = "Payloads/kernel.macho"\n'
                    'args = "data-persist=2 log-reserve=1024"\n'
                )
        else:
            cls.stage_dir = STAGE
        cls.keys = os.path.join(cls.tmp, "keys")
        r = run([PY, PUB, "keygen", "--out-dir", cls.keys])
        assert r.returncode == 0, r.stdout.decode()
        cls.priv = os.path.join(cls.keys, "ota_ed25519")
        cls.pub = os.path.join(cls.keys, "ota_ed25519.pub")

        # new stage = copy of real payload, with modified toml comment + modified adt so the update really changes files
        cls.new_stage = os.path.join(cls.tmp, "new-stage")
        shutil.copytree(os.path.join(cls.stage_dir, "EFI"), os.path.join(cls.new_stage, "EFI"))
        shutil.copy2(os.path.join(cls.stage_dir, "sharky-boot.cfg"), os.path.join(cls.new_stage, "sharky-boot.cfg"))
        with open(os.path.join(cls.new_stage, "EFI/UniXNU/unixnu.toml"), "a") as f:
            f.write("\n# ota test build 27.3.1\n")
        with open(os.path.join(cls.new_stage, "EFI/UniXNU/Payloads/kernel.macho.adt"), "wb") as f:
            f.write(build_minimal_adt(include_gpu_addon=True, extra_prop=("ota-build", b"27.3.1\x00")))

        # releases
        cls.rel_pub = os.path.join(cls.tmp, "rel-public")
        cls.rel_priv = os.path.join(cls.tmp, "rel-private")
        r = run([PY, PUB, "pack", "--stage", cls.new_stage, "--version", "27.3.1", "--out", cls.rel_pub,
                 "--privkey", cls.priv, "--mode", "public-oss", "--repo", "zus12873/unixnu-huanmeng",
                 "--mirrors", "https://gh-proxy.com/", "--notes", "e2e public"])
        assert r.returncode == 0, r.stdout.decode()
        r = run([PY, PUB, "pack", "--stage", cls.new_stage, "--version", "27.3.1", "--out", cls.rel_priv,
                 "--privkey", cls.priv, "--mode", "private-full", "--notes", "e2e private"])
        assert r.returncode == 0, r.stdout.decode()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # ---------- helpers
    def fresh_esp(self, name):
        esp = os.path.join(self.tmp, name)
        shutil.copytree(os.path.join(self.stage_dir, "EFI"), os.path.join(esp, "EFI"))
        shutil.copy2(os.path.join(self.stage_dir, "sharky-boot.cfg"), os.path.join(esp, "sharky-boot.cfg"))
        return esp

    def make_webroot(self, name, release):
        wr = os.path.join(self.tmp, name)
        shutil.rmtree(wr, ignore_errors=True)
        shutil.copytree(release, wr)
        return wr

    def client_cfg(self, name, base_url, token="", pubkey=None):
        d = os.path.join(self.tmp, name)
        os.makedirs(d, exist_ok=True)
        shutil.copy2(pubkey or self.pub, os.path.join(d, "ota_ed25519.pub"))
        cfg = {"channel": "stable", "base_url": base_url, "auth_token": token, "public_key": "ota_ed25519.pub",
               "timeout_seconds": 20}
        p = os.path.join(d, "config.json")
        with open(p, "w") as f:
            json.dump(cfg, f)
        return p

    def client(self, cfg, *args, env=None):
        e = {"UNIXNU_OTA_LOG": os.path.join(self.tmp, "client.log"), "UNIXNU_OTA_LOCK_FILE": os.path.join(self.tmp, "ota.lock")}
        if env:
            e.update(env)
        return run([PY, CLI, "--test-hooks", "--config", cfg] + list(args), env=e)

    def resign(self, rel):
        """Re-sign manifest.json in rel with the test key (for building malicious-but-signed packages)."""
        mp = os.path.join(rel, "manifest.json")
        if os.path.exists(mp + ".sig"):
            os.remove(mp + ".sig")
        r = subprocess.run(["/usr/bin/ssh-keygen", "-Y", "sign", "-f", self.priv, "-n", "unixnu-ota", mp],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        assert r.returncode == 0, r.stderr

    # ---------- 1. keygen + pack
    def test_01_keygen_and_pack(self):
        self.assertEqual(oct(os.stat(self.priv).st_mode & 0o777), "0o600")
        for rel, mode, gpu in ((self.rel_pub, "public-oss", False), (self.rel_priv, "private-full", True)):
            for n in ("manifest.json", "manifest.json.sig", "ota-27.3.1.tar.gz", "SHA256SUMS.txt"):
                self.assertTrue(os.path.isfile(os.path.join(rel, n)), n)
            with tarfile.open(os.path.join(rel, "ota-27.3.1.tar.gz")) as tf:
                names = tf.getnames()
            self.assertFalse(any("scratch-data" in n for n in names), names)
            self.assertFalse(any("sharky-boot" in n for n in names), names)
            self.assertIn("THIRD_PARTY_LICENSES.txt", names)
            self.assertEqual("EFI/UniXNU/Payloads/kernel.macho.gpuaddon" in names, gpu)
            with tarfile.open(os.path.join(rel, "ota-27.3.1.tar.gz")) as tf:
                lic = tf.extractfile("THIRD_PARTY_LICENSES.txt").read().decode()
            self.assertIn("BSD-2-Clause-Patent", lic)
            self.assertIn("BSD 2-Clause License", lic)
            self.assertIn("ShengUfs", lic)
            m = json.loads(Path(os.path.join(rel, "manifest.json")).read_bytes())
            self.assertEqual(m["mode"], mode)
            self.assertEqual(m["required_vroot_sha256"], sha(os.path.join(self.stage_dir, "EFI/UniXNU/Payloads/kernel.macho.vroot")))
            self.assertEqual(m["tarball"]["sha256"], sha(os.path.join(rel, "ota-27.3.1.tar.gz")))
            self.assertTrue(m["source"]["url"])
            r = run([PY, PUB, "verify", "--dir", rel, "--pubkey", self.pub])
            self.assertEqual(r.returncode, 0, r.stdout.decode())
        m = json.loads(Path(os.path.join(self.rel_pub, "manifest.json")).read_bytes())
        self.assertEqual(m["download_urls"][0], "https://gh-proxy.com/https://github.com/zus12873/unixnu-huanmeng/releases/download/ota-v27.3.1/ota-27.3.1.tar.gz")
        self.assertIn("https://github.com/zus12873/unixnu-huanmeng/releases/download/ota-v27.3.1/ota-27.3.1.tar.gz", m["download_urls"])
        # public-oss refuses to bundle proprietary gpuaddon even with --include-gpuaddon
        out = os.path.join(self.tmp, "rel-refuse")
        r = run([PY, PUB, "pack", "--stage", self.new_stage, "--version", "27.3.9", "--out", out,
                 "--privkey", self.priv, "--mode", "public-oss", "--include-gpuaddon"])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("CoreFP".encode(), r.stdout)

    # ---------- 2. tampered manifest signature
    def test_02_tampered_manifest_rejected(self):
        wr = self.make_webroot("web-tamper-manifest", self.rel_priv)
        mp = os.path.join(wr, "manifest.json")
        data = Path(mp).read_bytes().replace(b"e2e private", b"e2e PRIVATE")
        Path(mp).write_bytes(data)
        srv = Server(wr)
        try:
            esp = self.fresh_esp("esp-tamper-manifest")
            before = snapshot(esp)
            cfg = self.client_cfg("cfg-tamper-manifest", srv.url)
            r = self.client(cfg, "update", "--yes", "--esp-dir", esp)
            self.assertNotEqual(r.returncode, 0, r.stdout.decode())
            self.assertIn("签名", r.stdout.decode())
            self.assertEqual(snapshot(esp), before)
        finally:
            srv.stop()
        # wrong public key also rejected
        other = os.path.join(self.tmp, "otherkeys")
        run([PY, PUB, "keygen", "--out-dir", other])
        wr = self.make_webroot("web-wrongkey", self.rel_priv)
        srv = Server(wr)
        try:
            esp = self.fresh_esp("esp-wrongkey")
            before = snapshot(esp)
            cfg = self.client_cfg("cfg-wrongkey", srv.url, pubkey=os.path.join(other, "ota_ed25519.pub"))
            r = self.client(cfg, "update", "--yes", "--esp-dir", esp)
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual(snapshot(esp), before)
        finally:
            srv.stop()

    # ---------- 3. tampered tarball
    def test_03_tampered_tarball_rejected(self):
        wr = self.make_webroot("web-tamper-tar", self.rel_priv)
        tp = os.path.join(wr, "ota-27.3.1.tar.gz")
        b = bytearray(Path(tp).read_bytes())
        b[len(b) // 2] ^= 0xFF
        Path(tp).write_bytes(bytes(b))
        srv = Server(wr)
        try:
            esp = self.fresh_esp("esp-tamper-tar")
            before = snapshot(esp)
            cfg = self.client_cfg("cfg-tamper-tar", srv.url)
            r = self.client(cfg, "update", "--yes", "--esp-dir", esp)
            self.assertNotEqual(r.returncode, 0, r.stdout.decode())
            self.assertIn("SHA-256", r.stdout.decode())
            self.assertEqual(snapshot(esp), before)
        finally:
            srv.stop()

    # ---------- 3b. signed manifest but archive contains scratch-data.img / non-whitelisted file
    def test_03b_archive_with_scratch_data_rejected(self):
        wr = self.make_webroot("web-scratch", self.rel_priv)
        tp = os.path.join(wr, "ota-27.3.1.tar.gz")
        with tarfile.open(tp, "a" if False else "r:gz") as tf:
            members = [(m, tf.extractfile(m).read()) for m in tf.getmembers()]
        with tarfile.open(tp, "w:gz") as tf:
            for m, data in members:
                tf.addfile(m, io.BytesIO(data))
            evil = tarfile.TarInfo("EFI/UniXNU/Payloads/scratch-data.img")
            payload = b"evil"
            evil.size = len(payload)
            tf.addfile(evil, io.BytesIO(payload))
        mp = os.path.join(wr, "manifest.json")
        m = json.loads(Path(mp).read_bytes())
        m["tarball"]["sha256"] = sha(tp)
        m["tarball"]["size"] = os.path.getsize(tp)
        Path(mp).write_text(json.dumps(m, indent=2, sort_keys=True))
        self.resign(wr)
        srv = Server(wr)
        try:
            esp = self.fresh_esp("esp-scratch")
            before = snapshot(esp)
            cfg = self.client_cfg("cfg-scratch", srv.url)
            r = self.client(cfg, "update", "--yes", "--esp-dir", esp)
            self.assertNotEqual(r.returncode, 0, r.stdout.decode())
            self.assertIn("scratch-data", r.stdout.decode())
            self.assertEqual(snapshot(esp), before)
        finally:
            srv.stop()

    # ---------- 4. data-reset=1 / args too long
    def _bad_stage(self, name, mutate):
        st = os.path.join(self.tmp, name)
        shutil.rmtree(st, ignore_errors=True)
        shutil.copytree(os.path.join(self.stage_dir, "EFI"), os.path.join(st, "EFI"))
        p = os.path.join(st, "EFI/UniXNU/unixnu.toml")
        s = Path(p).read_text()
        Path(p).write_text(mutate(s))
        return st

    def test_04_toml_rules(self):
        def add_reset(s):
            return s.replace('fingerprint=1"\n[[entry]]\nid = "install"', 'fingerprint=1 data-reset=1"\n[[entry]]\nid = "install"', 1)
        def add_long(s):
            return s.replace('fingerprint=1"\n[[entry]]\nid = "install"', 'fingerprint=1 ' + "x" * 40 + '=1"\n[[entry]]\nid = "install"', 1)
        for name, mut, needle in (("stage-reset", add_reset, "data-reset"), ("stage-long", add_long, "995")):
            st = self._bad_stage(name, mut)
            toml = Path(os.path.join(st, "EFI/UniXNU/unixnu.toml")).read_text()
            self.assertNotEqual(toml, Path(os.path.join(self.stage_dir, "EFI/UniXNU/unixnu.toml")).read_text(), "mutation failed")
            # publisher rejects
            r = run([PY, PUB, "pack", "--stage", st, "--version", "27.3.2", "--out", os.path.join(self.tmp, "rel-" + name),
                     "--privkey", self.priv, "--mode", "private-full"])
            self.assertNotEqual(r.returncode, 0, r.stdout.decode())
            self.assertIn(needle, r.stdout.decode())

            # client rejects a signed package whose toml is bad (built by hand from the good private release)
            wr = self.make_webroot("web-" + name, self.rel_priv)
            tp = os.path.join(wr, "ota-27.3.1.tar.gz")
            bad_toml = toml.encode()
            with tarfile.open(tp, "r:gz") as tf:
                members = [(m, tf.extractfile(m).read()) for m in tf.getmembers()]
            with tarfile.open(tp, "w:gz") as tf:
                for m, data in members:
                    if m.name == "EFI/UniXNU/unixnu.toml":
                        data = bad_toml
                        m.size = len(data)
                    tf.addfile(m, io.BytesIO(data))
            mp = os.path.join(wr, "manifest.json")
            m = json.loads(Path(mp).read_bytes())
            m["tarball"]["sha256"] = sha(tp)
            m["tarball"]["size"] = os.path.getsize(tp)
            m["files"]["EFI/UniXNU/unixnu.toml"] = {"sha256": hashlib.sha256(bad_toml).hexdigest(), "size": len(bad_toml)}
            Path(mp).write_text(json.dumps(m, indent=2, sort_keys=True))
            self.resign(wr)
            srv = Server(wr)
            try:
                esp = self.fresh_esp("esp-" + name)
                before = snapshot(esp)
                cfg = self.client_cfg("cfg-" + name, srv.url)
                r = self.client(cfg, "update", "--yes", "--esp-dir", esp)
                self.assertNotEqual(r.returncode, 0, r.stdout.decode())
                self.assertIn(needle, r.stdout.decode())
                self.assertEqual(snapshot(esp), before)
            finally:
                srv.stop()

    # ---------- 5. vroot mismatch
    def test_05_vroot_mismatch_rejected(self):
        wr = self.make_webroot("web-vroot", self.rel_priv)
        srv = Server(wr)
        try:
            esp = self.fresh_esp("esp-vroot")
            with open(os.path.join(esp, "EFI/UniXNU/Payloads/kernel.macho.vroot"), "ab") as f:
                f.write(b"OTHER-ROOT")
            before = snapshot(esp)
            cfg = self.client_cfg("cfg-vroot", srv.url)
            r = self.client(cfg, "update", "--yes", "--esp-dir", esp)
            self.assertNotEqual(r.returncode, 0, r.stdout.decode())
            self.assertIn("根镜像", r.stdout.decode())
            self.assertEqual(snapshot(esp), before)
            self.assertFalse(os.path.exists(os.path.join(esp, "EFI/UniXNU/Payloads.prev")))
        finally:
            srv.stop()

    # ---------- 6/7/8 happy path (bearer), rollback, diagnose
    def test_06_happy_path_bearer_rollback_diagnose(self):
        wr = self.make_webroot("web-happy", self.rel_priv)
        srv = Server(wr, token="s3cr3t-token")
        try:
            esp = self.fresh_esp("esp-happy")
            orig = snapshot(esp)
            cfg = self.client_cfg("cfg-happy", srv.url, token="s3cr3t-token")

            # wrong token -> fail, unchanged
            bad = self.client_cfg("cfg-happy-bad", srv.url, token="wrong")
            r = self.client(bad, "update", "--yes", "--esp-dir", esp)
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual(snapshot(esp), orig)

            r = self.client(cfg, "check", "--esp-dir", esp)
            self.assertEqual(r.returncode, 10, r.stdout.decode())

            r = self.client(cfg, "update", "--dry-run", "--esp-dir", esp)
            self.assertEqual(r.returncode, 0, r.stdout.decode())
            self.assertEqual(snapshot(esp), orig)

            r = self.client(cfg, "update", "--yes", "--notify", "--esp-dir", esp)
            self.assertEqual(r.returncode, 0, r.stdout.decode())
            self.assertIn("Bearer s3cr3t-token", srv.seen_auth)

            m = json.loads(Path(os.path.join(wr, "manifest.json")).read_bytes())
            for rel in WHITELIST:
                self.assertEqual(sha(os.path.join(esp, rel)), m["files"][rel]["sha256"], rel)
            # backup exists and equals originals
            for rel in WHITELIST:
                b = os.path.join(esp, "EFI/UniXNU/unixnu.toml.prev") if rel.endswith("unixnu.toml") \
                    else os.path.join(esp, "EFI/UniXNU/Payloads.prev", os.path.basename(rel))
                self.assertTrue(os.path.isfile(b), b)
                self.assertEqual(sha(b), orig[rel], rel)
            self.assertTrue(os.path.isfile(os.path.join(esp, "EFI/UniXNU/Payloads.prev/ota-backup.json")))
            for rel in PROTECTED:
                self.assertEqual(sha(os.path.join(esp, rel)), orig[rel], rel)
            v = json.loads(Path(os.path.join(esp, "EFI/UniXNU/ota-version.json")).read_bytes())
            self.assertEqual(v["version"], "27.3.1")
            self.assertTrue(os.path.isfile(os.path.join(esp, "EFI/UniXNU/THIRD_PARTY_LICENSES.txt")))
            # nothing outside whitelist/backups/metadata changed or added
            after = snapshot(esp)
            allowed_new = {"EFI/UniXNU/unixnu.toml.prev", "EFI/UniXNU/Payloads.prev/unixnu.toml", "EFI/UniXNU/Payloads.prev/ota-backup.json",
                           "EFI/UniXNU/ota-version.json", "EFI/UniXNU/ota-state.json", "EFI/UniXNU/THIRD_PARTY_LICENSES.txt"}
            allowed_new |= {"EFI/UniXNU/Payloads.prev/" + os.path.basename(w) for w in WHITELIST}
            for k in after:
                if k not in orig:
                    self.assertIn(k, allowed_new, k)
                elif k not in WHITELIST:
                    self.assertEqual(after[k], orig[k], k)
            leftovers = [k for k in after if k.endswith(".ota-tmp")]
            self.assertEqual(leftovers, [])

            # second update: already latest
            r = self.client(cfg, "update", "--yes", "--esp-dir", esp)
            self.assertEqual(r.returncode, 0, r.stdout.decode())
            self.assertIn("最新", r.stdout.decode())

            # 8. diagnose
            dz = os.path.join(self.tmp, "diag.zip")
            r = self.client(cfg, "diagnose", "--esp-dir", esp, "--out", dz)
            self.assertEqual(r.returncode, 0, r.stdout.decode())
            with zipfile.ZipFile(dz) as z:
                self.assertIsNone(z.testzip())
                names = z.namelist()
            for n in ("macos_esp/EFI/UniXNU/unixnu.toml", "macos_esp/EFI/UniXNU/ota-version.json",
                      "macos_esp-listing.txt", "system/uname.txt", "logs/unixnu-ota.log"):
                self.assertIn(n, names)
            with zipfile.ZipFile(dz) as z:
                self.assertNotIn(b"s3cr3t-token", z.read("config/config.redacted.json"))
                self.assertIn(b"testing harness", z.read("system/diskutil-list.txt"))

            # 7. rollback
            r = self.client(cfg, "rollback", "--esp-dir", esp)
            self.assertEqual(r.returncode, 0, r.stdout.decode())
            for rel in WHITELIST + PROTECTED:
                self.assertEqual(sha(os.path.join(esp, rel)), orig[rel], rel)
        finally:
            srv.stop()

    # ---------- public-oss keeps installed gpuaddon; mirror-less base_url
    def test_09_public_oss_keeps_gpuaddon(self):
        wr = self.make_webroot("web-pub", self.rel_pub)
        mp = os.path.join(wr, "manifest.json")
        m_loc = json.loads(Path(mp).read_bytes())
        m_loc["download_urls"] = []
        Path(mp).write_text(json.dumps(m_loc, indent=2, sort_keys=True))
        self.resign(wr)
        srv = Server(wr)
        try:
            esp = self.fresh_esp("esp-pub")
            orig = snapshot(esp)
            cfg = self.client_cfg("cfg-pub", srv.url)
            r = self.client(cfg, "update", "--yes", "--esp-dir", esp)
            self.assertEqual(r.returncode, 0, r.stdout.decode())
            g = "EFI/UniXNU/Payloads/kernel.macho.gpuaddon"
            self.assertEqual(sha(os.path.join(esp, g)), orig[g])
            m = json.loads(Path(os.path.join(wr, "manifest.json")).read_bytes())
            self.assertEqual(sha(os.path.join(esp, "EFI/UniXNU/unixnu.toml")), m["files"]["EFI/UniXNU/unixnu.toml"]["sha256"])
            r = self.client(cfg, "rollback", "--esp-dir", esp)
            self.assertEqual(r.returncode, 0, r.stdout.decode())
            for rel in WHITELIST:
                self.assertEqual(sha(os.path.join(esp, rel)), orig[rel], rel)
        finally:
            srv.stop()

    # ---------- installer into a fake HOME (OTA-05: strict isolated PATH + no-pause on errors)
    def test_10_installer_fake_home(self):
        pkg = os.path.join(self.tmp, "client-pkg")
        shutil.rmtree(pkg, ignore_errors=True)
        shutil.copytree(os.path.join(ROOT, "client"), pkg)
        shutil.copy2(self.pub, os.path.join(pkg, "ota_ed25519.pub"))
        shutil.copy2(os.path.join(pkg, "config.json.example"), os.path.join(pkg, "config.json"))
        home = os.path.join(self.tmp, "fake__home")
        shutil.rmtree(home, ignore_errors=True)
        os.makedirs(home, exist_ok=True)

        # Build a strictly controlled PATH containing ONLY whitelisted safe utilities + stub launchctl (NO /bin or /usr/sbin!)
        fake_bin = os.path.join(self.tmp, "fakebin-strict")
        shutil.rmtree(fake_bin, ignore_errors=True)
        os.makedirs(fake_bin, exist_ok=True)
        for tool in ("cp", "mkdir", "chmod", "sed", "plutil", "id", "dirname", "pwd", "cat", "rm"):
            real = shutil.which(tool)
            if real:
                os.symlink(real, os.path.join(fake_bin, tool))
        lc_log = os.path.join(home, "launchctl-calls.log")
        lc_stub = os.path.join(fake_bin, "launchctl")
        with open(lc_stub, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/bash\necho \"$*\" >> \"" + lc_log + "\"\nexit 0\n")
        os.chmod(lc_stub, 0o755)

        def run_iso(script_path, extra_env):
            e = {"HOME": home, "PATH": fake_bin, "UNIXNU_OTA_NO_GUI": "1"}
            e.update(extra_env)
            # Verify launchctl resolves ONLY to our stub before running installer
            chk = subprocess.run(["/bin/bash", "--noprofile", "--norc", "-c", "command -v launchctl"],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=e, timeout=10)
            self.assertEqual(chk.stdout.decode().strip(), lc_stub)
            r_fd, w_fd = os.pipe()
            try:
                return subprocess.run(["/bin/bash", "--noprofile", "--norc", script_path],
                                      stdin=r_fd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                      env=e, timeout=15)
            finally:
                os.close(r_fd)
                os.close(w_fd)

        # Case A: UNIXNU_OTA_SKIP_LAUNCHCTL=1 must NEVER invoke launchctl and must not pause
        r = run_iso(os.path.join(pkg, "Install-OTA-Updater.command"),
                    {"UNIXNU_OTA_SKIP_LAUNCHCTL": "1", "UNIXNU_OTA_NO_PAUSE": "1"})
        out_a = r.stdout.decode("utf-8", "replace")
        self.assertEqual(r.returncode, 0, out_a)
        self.assertIn("跳过 launchctl 加载", out_a)
        self.assertFalse(os.path.exists(lc_log), "launchctl was invoked despite UNIXNU_OTA_SKIP_LAUNCHCTL=1")

        dest = os.path.join(home, "Library/Application Support/UniXNU-OTA")
        for n in ("unixnu-ota.py", "config.json", "ota_ed25519.pub"):
            self.assertTrue(os.path.isfile(os.path.join(dest, n)), n)
        la = os.path.join(home, "Library/LaunchAgents/com.unixnu.ota.plist")
        self.assertEqual(run(["/usr/bin/plutil", "-lint", la]).returncode, 0)
        agent = plistlib.loads(Path(la).read_bytes())
        self.assertEqual(agent["Label"], "com.unixnu.ota")
        self.assertEqual(agent["StartInterval"], 21600)
        self.assertEqual(agent["ProgramArguments"], [
            "/usr/bin/python3", os.path.join(dest, "unixnu-ota.py"), "--config",
            os.path.join(dest, "config.json"), "check", "--notify"])
        for field in ("StandardOutPath", "StandardErrorPath"):
            self.assertEqual(agent[field], os.path.join(home, "Library/Logs/unixnu-ota.log"))
        for n in ("检查并安装系统更新.command", "回退上一版本.command", "导出诊断日志.command"):
            p = os.path.join(home, "Desktop", n)
            self.assertTrue(os.access(p, os.X_OK), n)
            self.assertEqual(run(["/bin/bash", "-n", p]).returncode, 0)

        # Case B: UNIXNU_OTA_SKIP_LAUNCHCTL=0 invokes ONLY the stubbed launchctl (never real session)
        r2 = run_iso(os.path.join(pkg, "Install-OTA-Updater.command"),
                     {"UNIXNU_OTA_SKIP_LAUNCHCTL": "0", "UNIXNU_OTA_NO_PAUSE": "1"})
        out_b = r2.stdout.decode("utf-8", "replace")
        self.assertEqual(r2.returncode, 0, out_b)
        self.assertTrue(os.path.isfile(lc_log), "expected stubbed launchctl to be called when SKIP=0")
        with open(lc_log, encoding="utf-8") as fh:
            calls = fh.read()
        self.assertIn("bootout", calls)
        self.assertIn("bootstrap", calls)
        self.assertIn(la, calls)

        uninstall = os.path.join(pkg, "Uninstall-OTA-Updater.command")
        with open(lc_stub, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/bash\necho \"$*\" >> \"" + lc_log + "\"\nexit 5\n")
        failure = run_iso(uninstall, {"UNIXNU_OTA_SKIP_LAUNCHCTL": "0"})
        self.assertNotEqual(failure.returncode, 0)
        self.assertIn("无法停止", failure.stdout.decode())
        self.assertTrue(os.path.isfile(la))
        size = os.path.getsize(lc_log)
        result = run_iso(uninstall, {"UNIXNU_OTA_SKIP_LAUNCHCTL": "1"})
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(os.path.getsize(lc_log), size)
        self.assertFalse(os.path.exists(la))
        self.assertFalse(os.path.exists(dest))

        # Case C: Error path (missing config.json) respects UNIXNU_OTA_NO_PAUSE=1 and exits immediately
        os.remove(os.path.join(pkg, "config.json"))
        r3 = run_iso(os.path.join(pkg, "Install-OTA-Updater.command"),
                     {"UNIXNU_OTA_SKIP_LAUNCHCTL": "1", "UNIXNU_OTA_NO_PAUSE": "1"})
        self.assertNotEqual(r3.returncode, 0)
        self.assertIn("缺少 config.json", r3.stdout.decode("utf-8", "replace"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
