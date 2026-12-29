import hashlib
import hmac
import re
import struct
import tempfile
import unittest
from pathlib import Path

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

    def test_signature(self):
        (self.dir / "game.pck").write_bytes(make_pck(3))
        out = self.dir / "out"
        godot_audit.harden(self.dir, out, strict=True)
        script = (out / "integrity.gd").read_text()
        self.assertIn("const STRICT := true", script)
        key = re.search(r'const KEY := "(\w+)"', script).group(1)
        expected = hmac.new(key.encode(), (out / "integrity.json").read_bytes(), hashlib.sha256).hexdigest()
        self.assertEqual(expected, (out / "integrity.sig").read_text())


if __name__ == "__main__":
    unittest.main()
