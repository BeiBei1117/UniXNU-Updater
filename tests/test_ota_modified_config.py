#!/usr/bin/env python3
"""Offline tests for exact SHA-256 mismatch diagnostics, --allow-modified-config, and ota-esp-check.py."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
OTA_ROOT = HERE.parent
CLIENT_PY = OTA_ROOT / "client" / "unixnu-ota.py"
SWIFT_BIN = OTA_ROOT / "gui" / "build" / "UniXNU Updater.app" / "Contents" / "MacOS" / "UniXNU Updater"
CHECK_SCRIPT = OTA_ROOT / "scripts" / "ota-esp-check.py"


def load_ota_module():
    spec = importlib.util.spec_from_file_location("unixnu_ota_mod", CLIENT_PY)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ModifiedConfigTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ota = load_ota_module()
        sys.path.insert(0, str(HERE))
        import test_ota_acceptance as acc
        cls.acc = acc

    def _make_esp(self, root: Path, dpu_layers: int = 1, extra_args: str = ""):
        esp = root / "esp"
        payloads = esp / "EFI" / "UniXNU" / "Payloads"
        payloads.mkdir(parents=True)
        adt = self.acc.build_minimal_adt(ramdisk="DataRamdisk")
        vroot = b"V" * 64
        tc = self.acc.make_valid_trustcache(b"TC")
        kern = self.acc.make_valid_kernel_macho(b"K1")
        gpu = b"\x00" * 16
        hmac_json = b'{"ok":true}'
        seed = b"SEED_DATA_1234"
        toml_text = (
            'version = 1\n'
            '[boot]\n'
            'timeout = 1\n'
            'default = "xnu"\n'
            '[[entry]]\n'
            'id = "xnu"\n'
            'title = "Boot"\n'
            'type = "xnu"\n'
            'path = "Payloads/kernel.macho"\n'
            'initrd = "Payloads/scratch-data.img"\n'
            f'args = "data-persist=2 dpu-layers={dpu_layers}{extra_args}"\n'
        ).encode("utf-8")
        lic = b"MIT\n"

        files = {
            "EFI/UniXNU/Payloads/kernel.macho": kern,
            "EFI/UniXNU/Payloads/kernel.macho.adt": adt,
            "EFI/UniXNU/Payloads/kernel.macho.trustcache": tc,
            "EFI/UniXNU/Payloads/kernel.macho.vroot": vroot,
            "EFI/UniXNU/Payloads/kernel.macho.crypto-hmac.json": hmac_json,
            "EFI/UniXNU/Payloads/kernel.macho.gpuaddon": gpu,
            "EFI/UniXNU/unixnu.toml": toml_text,
            "EFI/UniXNU/THIRD_PARTY_LICENSES.txt": lic,
        }
        hashes = {}
        for rel, data in files.items():
            p = esp / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            hashes[rel] = sha256_bytes(data)
        (payloads / "scratch-data.img").write_bytes(seed)
        ver = {
            "version": "0.0.3",
            "version_epoch": 1,
            "base_os": "macOS 27.3 (26C5035r)",
            "manifest_sha256": "a" * 64,
            "files": hashes,
            "initrd_sha256": {"efi/unixnu/payloads/scratch-data.img": sha256_bytes(seed)},
        }
        (esp / "EFI/UniXNU/ota-version.json").write_text(json.dumps(ver, indent=2), encoding="utf-8")
        return esp, ver, toml_text

    def test_exact_mismatch_diagnostics_and_formatter_edges(self):
        with tempfile.TemporaryDirectory() as td:
            esp, ver, _ = self._make_esp(Path(td))
            old_kern = ver["files"]["EFI/UniXNU/Payloads/kernel.macho"]
            (esp / "EFI/UniXNU/Payloads/kernel.macho").write_bytes(b"TAMPERED")
            new_kern = sha256_bytes(b"TAMPERED")
            (esp / "EFI/UniXNU/Payloads/kernel.macho.gpuaddon").unlink()

            with self.assertRaises(self.ota.OtaError) as ctx:
                self.ota._verify_live_matches_version_files(str(esp), ver, allow_modified_config=True)
            self.assertNotIsInstance(ctx.exception, self.ota.OnlyTomlModifiedError)
            msg = str(ctx.exception)
            self.assertIn("EFI/UniXNU/Payloads/kernel.macho", msg)
            self.assertIn(f"live={new_kern[:12]}", msg)
            self.assertIn(f"want={old_kern[:12]}", msg)
            self.assertIn("EFI/UniXNU/Payloads/kernel.macho.gpuaddon: MISSING", msg)
            self.assertNotIn("--allow-modified-config", msg)

        # Prefix collision prints full digests; missing key vs explicit None distinguished.
        a = "0123456789ab" + "1" * 52
        b = "0123456789ab" + "2" * 52
        diffs, text = self.ota._format_version_file_mismatches({"x": a, "y": None}, {"x": b})
        self.assertEqual(diffs, ["x", "y"])
        self.assertIn(a, text)
        self.assertIn(b, text)
        self.assertIn("y: MISSING_KEY", text)

    def test_only_toml_modified_strict_validation_and_provenance(self):
        with tempfile.TemporaryDirectory() as td:
            esp, ver, orig_toml = self._make_esp(Path(td), dpu_layers=1)
            mod_toml = orig_toml.replace(b"dpu-layers=1", b"dpu-layers=2")
            (esp / "EFI/UniXNU/unixnu.toml").write_bytes(mod_toml)
            want_sha = sha256_bytes(orig_toml)
            live_sha = sha256_bytes(mod_toml)

            with self.assertRaises(self.ota.OnlyTomlModifiedError) as ctx:
                self.ota._verify_live_matches_version_files(str(esp), ver)
            self.assertIn("--allow-modified-config", str(ctx.exception))

            # Duplicate data-persist must be rejected strictly even with allow_modified_config=True.
            dup_toml = orig_toml.replace(b"dpu-layers=1", b"dpu-layers=2 data-persist=2")
            (esp / "EFI/UniXNU/unixnu.toml").write_bytes(dup_toml)
            with self.assertRaises(self.ota.OtaError):
                self.ota._verify_live_matches_version_files(str(esp), ver, allow_modified_config=True)

            # Valid modification accepted; second edit preserves original_toml_sha256.
            (esp / "EFI/UniXNU/unixnu.toml").write_bytes(mod_toml)
            self.assertTrue(self.ota._verify_live_matches_version_files(str(esp), ver, allow_modified_config=True))
            eff1 = self.ota._effective_prev_ver_for_modified_toml(str(esp), ver, live_sha, toml_bytes=mod_toml)
            self.assertEqual(eff1["original_toml_sha256"], want_sha)

            mod2 = orig_toml.replace(b"dpu-layers=1", b"dpu-layers=4")
            (esp / "EFI/UniXNU/unixnu.toml").write_bytes(mod2)
            sha2 = sha256_bytes(mod2)
            eff2 = self.ota._effective_prev_ver_for_modified_toml(str(esp), eff1, sha2, toml_bytes=mod2)
            self.assertEqual(eff2["original_toml_sha256"], want_sha)
            self.assertEqual(eff2["files"]["EFI/UniXNU/unixnu.toml"], sha2)

            # Exclusive sidecar save and idempotent reuse on retry.
            bak1 = self.ota._save_modified_toml_backup(str(esp), "0.0.3", mod2, sha2)
            bak2 = self.ota._save_modified_toml_backup(str(esp), "0.0.3", mod2, sha2, existing_rel=bak1, existing_sha=sha2)
            self.assertEqual(bak1, bak2)
            self.assertEqual((esp / bak1).read_bytes(), mod2)

            # Seed mismatch still fails closed.
            (esp / "EFI/UniXNU/Payloads/scratch-data.img").write_bytes(b"BAD_SEED")
            with self.assertRaises(self.ota.OtaError) as sctx:
                self.ota._verify_live_matches_version_files(str(esp), ver, allow_modified_config=True)
            self.assertIn("initrd seed", str(sctx.exception))

    def test_persisted_authorization_binding_strict(self):
        manifest = {"version": "0.0.4", "_manifest_sha256": "b" * 64}
        good = {
            "phase": "backing_up",
            "allow_modified_config": True,
            "tx_id": "abc",
            "target_version": "0.0.4",
            "manifest_sha256": "b" * 64,
            "source_version": "0.0.3",
            "source_version_sha256": "c" * 64,
            "source_files": {},
            "initrd_sha256": {},
        }
        self.assertTrue(self.ota._can_inherit_modified_config(good, manifest))
        bad_str = dict(good, allow_modified_config="false")
        self.assertFalse(self.ota._can_inherit_modified_config(bad_str, manifest))
        bad_ver = dict(good, target_version="0.0.5")
        self.assertFalse(self.ota._can_inherit_modified_config(bad_ver, manifest))
        bad_missing = dict(good)
        bad_missing.pop("source_files")
        self.assertFalse(self.ota._can_inherit_modified_config(bad_missing, manifest))

    def test_backup_meta_and_seedless_canonicalization(self):
        with tempfile.TemporaryDirectory() as td:
            esp, ver, orig_toml = self._make_esp(Path(td), dpu_layers=1)
            mod_toml = orig_toml.replace(b"dpu-layers=1", b"dpu-layers=2")
            (esp / "EFI/UniXNU/unixnu.toml").write_bytes(mod_toml)
            live_sha = sha256_bytes(mod_toml)
            eff = self.ota._effective_prev_ver_for_modified_toml(str(esp), ver, live_sha, toml_bytes=mod_toml)
            meta = {
                "previous_version": "0.0.3",
                "from_version": "0.0.3",
                "previous_version_file": eff,
                "files": dict(eff["files"]),
                "initrd_sha256": dict(ver["initrd_sha256"]),
            }
            self.assertFalse(self.ota._live_matches_backup_files(str(esp), meta, allow_modified_config=False))
            self.assertTrue(self.ota._live_matches_backup_files(str(esp), meta, allow_modified_config=True))

    def test_swift_cli_rejects_allow_modified_config_outside_update(self):
        if not SWIFT_BIN.is_file():
            self.skipTest("Swift app not built")
        r = subprocess.run([str(SWIFT_BIN), "--check", "--allow-modified-config"], capture_output=True, text=True, timeout=10)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--allow-modified-config", r.stdout + r.stderr)

    def test_esp_check_script_security_and_restore(self):
        with tempfile.TemporaryDirectory() as td:
            esp, ver, orig_toml = self._make_esp(Path(td), dpu_layers=1)
            good_bak = Path(td) / "good.bak"
            bad_bak = Path(td) / "bad.bak"
            good_bak.write_bytes(orig_toml)
            bad_bak.write_bytes(orig_toml.replace(b"dpu-layers=1", b"dpu-layers=9"))

            r = subprocess.run([sys.executable, str(CHECK_SCRIPT), "--esp", str(esp)], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

            # Corrupt JSON / empty files return controlled rc=2.
            vp = esp / "EFI/UniXNU/ota-version.json"
            saved_ver = vp.read_text()
            vp.write_text("{bad json")
            r = subprocess.run([sys.executable, str(CHECK_SCRIPT), "--esp", str(esp)], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 2)
            vp.write_text(json.dumps({"version": "0.0.3", "files": {}}))
            r = subprocess.run([sys.executable, str(CHECK_SCRIPT), "--esp", str(esp)], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 2)
            vp.write_text(saved_ver)

            # Missing initrd seed reports DIFF (rc=1).
            seed_p = esp / "EFI/UniXNU/Payloads/scratch-data.img"
            saved_seed = seed_p.read_bytes()
            seed_p.unlink()
            r = subprocess.run([sys.executable, str(CHECK_SCRIPT), "--esp", str(esp)], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 1)
            seed_p.write_bytes(saved_seed)

            # Active, unknown, null, or non-string OTA transaction phase blocks restore.
            st_p = esp / "EFI/UniXNU/ota-state.json"
            for bad_phase in ({"phase": "writing"}, {"phase": "mystery"}, {"phase": None}, {"phase": ["writing"]}):
                st_p.write_text(json.dumps(bad_phase))
                r = subprocess.run([sys.executable, str(CHECK_SCRIPT), "--esp", str(esp), "--restore-toml", str(good_bak)],
                                   capture_output=True, text=True, timeout=10)
                self.assertEqual(r.returncode, 2, f"expected rc=2 for {bad_phase}: {r.stdout} {r.stderr}")
            st_p.unlink()

            # Invalid version metadata (factory, whitespace, negative/bool epoch) returns controlled rc=2.
            for bad_ver in (
                dict(ver, version="factory"),
                dict(ver, version=" 0.0.3 "),
                dict(ver, version_epoch=-1),
                dict(ver, version_epoch=True),
            ):
                vp.write_text(json.dumps(bad_ver))
                r = subprocess.run([sys.executable, str(CHECK_SCRIPT), "--esp", str(esp)], capture_output=True, text=True, timeout=10)
                self.assertEqual(r.returncode, 2, f"expected rc=2 for {bad_ver['version']}/{bad_ver.get('version_epoch')}")
            vp.write_text(saved_ver)

            # Two restores within 1 second create distinct sidecars (no overwrite).
            mod1 = orig_toml.replace(b"dpu-layers=1", b"dpu-layers=2")
            mod2 = orig_toml.replace(b"dpu-layers=1", b"dpu-layers=4")
            (esp / "EFI/UniXNU/unixnu.toml").write_bytes(mod1)
            r = subprocess.run([sys.executable, str(CHECK_SCRIPT), "--esp", str(esp), "--restore-toml", str(bad_bak)],
                               capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 2)
            self.assertEqual((esp / "EFI/UniXNU/unixnu.toml").read_bytes(), mod1)

            r = subprocess.run([sys.executable, str(CHECK_SCRIPT), "--esp", str(esp), "--restore-toml", str(good_bak)],
                               capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            (esp / "EFI/UniXNU/unixnu.toml").write_bytes(mod2)
            r = subprocess.run([sys.executable, str(CHECK_SCRIPT), "--esp", str(esp), "--restore-toml", str(good_bak)],
                               capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            sidecars = sorted((esp / "EFI/UniXNU").glob("unixnu.toml.bak-before-restore-*"))
            self.assertEqual(len(sidecars), 2)
            self.assertEqual({p.read_bytes() for p in sidecars}, {mod1, mod2})


if __name__ == "__main__":
    unittest.main()
