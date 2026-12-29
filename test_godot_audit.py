import re
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import godot_audit

SCRIPT = b'var api_key = "abcdefgh12345678"\n'


def make_pck(version):
    name = b"res://main.gd\0\0\0"

    def entry(offset):
        e = struct.pack("<II", 1, len(name)) + name + struct.pack("<QQ", offset, len(SCRIPT)) + bytes(16)
        return e + (bytes(4) if version >= 2 else b"")

    head = b"GDPC" + struct.pack("<IIII", version, 4, 5, 0)
    if version == 1:
        head += bytes(64)
        offset = len(head) + len(entry(0))
        return head + entry(offset) + SCRIPT
    if version == 2:
        base = len(head) + 12 + 64 + len(entry(0))
        return head + struct.pack("<IQ", 0, base) + bytes(64) + entry(0) + SCRIPT
    base = len(head) + 20 + 64
    head += struct.pack("<IQQ", 2, base, base + len(SCRIPT)) + bytes(64)
    return head + SCRIPT + entry(0)


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def check(self, data, filename="game.pck"):
        path = self.dir / filename
        path.write_bytes(data)
        report = godot_audit.scan(path)
        self.assertEqual(len(report["secrets"]), 1)
        self.assertNotIn("abcdefgh12345678", str(report))

    def test_formats(self):
        for version in (1, 2, 3):
            with self.subTest(version=version):
                self.check(make_pck(version))

    def test_embedded(self):
        pck = make_pck(3)
        self.check(b"MZ" + bytes(100) + pck + struct.pack("<Q", len(pck)) + b"GDPC", "game.exe")

    def test_json_save_and_key_kept(self):
        (self.dir / "slot1.save").write_text('{"gold": 5}')
        self.assertEqual(len(godot_audit.scan(self.dir)["json_saves"]), 1)
        out = self.dir / "out"
        godot_audit.harden(self.dir, out)
        first = (out / "integrity.gd").read_text()
        godot_audit.harden(self.dir, out)
        self.assertEqual(first, (out / "integrity.gd").read_text())

    def verify(self, out):
        return subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(out / "public.pem"),
                               "-signature", str(out / "integrity.sig"), str(out / "integrity.json")],
                              capture_output=True).returncode == 0

    def test_signature(self):
        (self.dir / "game.pck").write_bytes(make_pck(3))
        (self.dir / "override.cfg").write_text("x")
        out = self.dir / "out"
        godot_audit.harden(self.dir, out, strict=True, tag="tester07")
        script = (out / "integrity.gd").read_text()
        self.assertIn("const STRICT := true", script)
        self.assertIn('const BUILD_TAG := "tester07"', script)
        self.assertIn("BEGIN PUBLIC KEY", script)
        self.assertNotIn("PRIVATE KEY", script)
        self.assertIsNone(re.search(r"@[A-Z]+@", script))
        self.assertIn("override.cfg", (out / "integrity.json").read_text())
        self.assertTrue(self.verify(out))
        with (out / "integrity.json").open("ab") as f:
            f.write(b" ")
        self.assertFalse(self.verify(out))

    def test_env_file(self):
        (self.dir / ".env").write_text('API_KEY="abcdefgh12345678"')
        self.assertEqual(len(godot_audit.scan(self.dir)["secrets"]), 1)

    def test_compressed_tokens(self):
        # fake decompressor, so this runs without zstd installed
        data = b"GDSC" + struct.pack("<II", 100, len(SCRIPT)) + b"packed"
        path = self.dir / "main.gdc"
        path.write_bytes(data)
        with mock.patch.object(godot_audit, "unzstd", return_value=SCRIPT):
            self.assertEqual(len(godot_audit.scan(path)["secrets"]), 1)
        with mock.patch.object(godot_audit, "unzstd", return_value=None):
            self.assertEqual(len(godot_audit.scan(path)["not_scanned"]), 1)

if __name__ == "__main__":
    unittest.main()
