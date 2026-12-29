#!/usr/bin/env python3
"""Check what someone could pull out of your exported Godot game."""

import argparse
import hashlib
import hmac
import json
import re
import secrets
import struct
import sys
from pathlib import Path

MAGIC = b"GDPC"
DIR_ENCRYPTED = 1
REL_FILEBASE = 2
SPARSE_BUNDLE = 4
FILE_ENCRYPTED = 1

TEXT_EXT = {".gd", ".cfg", ".ini", ".json", ".tscn", ".tres", ".txt", ".godot", ".env"}
SCAN_EXT = TEXT_EXT | {".gdc", ".scn", ".res", ".binary"}
SAVE_EXT = {".json", ".save", ".sav", ".dat"}

KEY_PATTERNS = [
    ("AWS access key", r"AKIA[0-9A-Z]{16}"),
    ("Google API key", r"AIza[0-9A-Za-z_\-]{35}"),
    ("GitHub token", r"gh[pousr]_[0-9A-Za-z]{36,}"),
    ("Stripe secret key", r"sk_(?:live|test)_[0-9A-Za-z]{16,}"),
    ("sk- style key", r"\bsk-[0-9A-Za-z_\-]{20,}"),
    ("Discord webhook", r"https://discord(?:app)?\.com/api/webhooks/\d+/[\w\-]+"),
    ("private key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("hardcoded secret", r"""(?i)(?:api_?key|secret|token|password|passwd)\w*["']?\s*(?::\s*String\s*)?(?::=|=|:)\s*["']([^"'\s]{8,})["']"""),
]


def mask(value):
    # never print a full key, the report might end up in a CI log
    return value[:4] + "..." + f"({len(value)} chars)"


def find_pack_start(f, size):
    f.seek(0)
    if f.read(4) == MAGIC:
        return 0
    # pck embedded in the executable: [pck][u64 size][magic] at the end
    if size < 12:
        return None
    f.seek(size - 12)
    pck_size, magic = struct.unpack("<Q4s", f.read(12))
    if magic != MAGIC or pck_size > size - 12:
        return None
    start = size - 12 - pck_size
    f.seek(start)
    return start if f.read(4) == MAGIC else None


def read_pck(path):
    """Return (info, entries). Entries are (name, offset, size, encrypted)."""
    size = path.stat().st_size
    with path.open("rb") as f:
        start = find_pack_start(f, size)
        if start is None:
            return None

        def u32():
            return struct.unpack("<I", f.read(4))[0]

        def u64():
            return struct.unpack("<Q", f.read(8))[0]

        f.seek(start + 4)
        version, major, minor, patch = u32(), u32(), u32(), u32()
        if version not in (1, 2, 3, 4):
            raise ValueError(f"unknown pack format {version}")

        flags, base = 0, 0
        if version >= 2:
            flags, base = u32(), u64()
            if version >= 3 or flags & REL_FILEBASE:
                base += start

        info = {"engine": f"{major}.{minor}.{patch}", "format": version,
                "dir_encrypted": bool(flags & DIR_ENCRYPTED)}

        if version >= 3:
            dir_offset = u64() + start
            if version == 4 and flags & SPARSE_BUNDLE and flags & DIR_ENCRYPTED:
                f.read(32)  # salt
            f.seek(dir_offset)
        else:
            f.read(64)  # reserved

        if info["dir_encrypted"]:
            return info, []

        entries = []
        for _ in range(u32()):
            length = u32()
            if length > 4096:
                raise ValueError("file table looks corrupted")
            name = f.read(length).rstrip(b"\0").decode("utf-8", "replace")
            offset, fsize = u64(), u64()
            f.read(16)  # md5
            file_flags = u32() if version >= 2 else 0
            entries.append((name, base + offset, fsize, bool(file_flags & FILE_ENCRYPTED)))
        return info, entries


def scan_blob(name, data, report):
    ext = Path(name).suffix.lower()

    if ext == ".gd":
        report["plain_scripts"].append(name)
    elif ext == ".gdc":
        report["compiled_scripts"].append(name)
        # header: "GDSC", u32 version, u32 decompressed size (0 = not compressed)
        if data[:4] == b"GDSC" and len(data) >= 12 and struct.unpack("<I", data[8:12])[0]:
            report["not_scanned"].append(f"{name} (compressed tokens)")
            return

    # works for text files and for string constants inside binary ones
    text = data.decode("utf-8", "replace")
    report["strings"] += len(re.findall(r"[\x20-\x7e]{6,}", text))

    seen = set()
    for label, pattern in KEY_PATTERNS:
        for m in re.finditer(pattern, text):
            value = m.group(m.lastindex or 0)
            if value not in seen:
                seen.add(value)
                report["secrets"].append((name, label, mask(value)))


def check_save(path, report):
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return
    if isinstance(data, (dict, list)):
        report["json_saves"].append(str(path))


def scan(target, saves=None):
    report = {"packs": [], "plain_scripts": [], "compiled_scripts": [], "strings": 0,
              "secrets": [], "json_saves": [], "not_scanned": []}

    files = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file())

    for path in files:
        ext = path.suffix.lower()
        try:
            pck = read_pck(path) if ext in (".pck", ".exe", ".x86_64", "") else None
            if pck:
                info, entries = pck
                report["packs"].append({"file": str(path), **info})
                with path.open("rb") as f:
                    for name, offset, size, encrypted in entries:
                        if encrypted:
                            report["not_scanned"].append(f"{name} (encrypted)")
                            continue
                        if Path(name).suffix.lower() not in SCAN_EXT:
                            continue
                        f.seek(offset)
                        scan_blob(name, f.read(size), report)
            elif ext in SCAN_EXT:
                scan_blob(str(path), path.read_bytes(), report)
        except (OSError, ValueError, struct.error) as e:
            report["not_scanned"].append(f"{path} ({e})")

    # only look for saves where we were told to, or loose in the game folder
    if saves:
        candidates = saves.rglob("*")
    else:
        candidates = files if target.is_dir() else []
    for path in candidates:
        if path.is_file() and path.suffix.lower() in SAVE_EXT:
            check_save(path, report)

    return report


def print_report(r):
    for p in r["packs"]:
        print(f"Pack: {p['file']} (Godot {p['engine']}, format {p['format']})")
        if p["dir_encrypted"]:
            print("  file list is encrypted, contents not scanned")
    if not r["packs"]:
        print("No pck found, scanned loose files only.")

    print(f"\nPlain .gd scripts: {len(r['plain_scripts'])}")
    for name in r["plain_scripts"][:10]:
        print(f"  {name}")
    print(f"Compiled .gdc scripts: {len(r['compiled_scripts'])}")
    print(f"Readable strings (rough count): {r['strings']}")

    print(f"\nPossible secrets: {len(r['secrets'])}")
    for name, label, value in r["secrets"]:
        print(f"  [{label}] {name}: {value}")
    if r["secrets"]:
        print("  Revoke real keys and move them to a server. Obfuscating them is not enough.")

    print(f"\nUnencrypted JSON files that look editable: {len(r['json_saves'])}")
    for name in r["json_saves"]:
        print(f"  {name}")

    if r["not_scanned"]:
        print(f"\nNot scanned: {len(r['not_scanned'])}")
        for item in r["not_scanned"][:10]:
            print(f"  {item}")
        print("  A clean result does not cover these.")


GD_TEMPLATE = '''extends Node
# Add this as an autoload. Generated by godot_audit.py
# This stops casual tampering. It will not stop someone who reads your code.

const KEY := "@KEY@"
const MANIFEST := "integrity.json"
const SIGNATURE := "integrity.sig"
const STRICT := @STRICT@


func _ready() -> void:
	if OS.has_feature("editor"):
		return
	var bad := verify_files()
	if not bad.is_empty():
		push_warning("Integrity check failed: %s" % ", ".join(bad))
		if STRICT:
			get_tree().quit(1)


func verify_files() -> PackedStringArray:
	var bad := PackedStringArray()
	var dir := OS.get_executable_path().get_base_dir()
	var raw := FileAccess.get_file_as_bytes(dir.path_join(MANIFEST))
	var sig := FileAccess.get_file_as_string(dir.path_join(SIGNATURE)).strip_edges()
	# check the signature first, so an edited manifest is not trusted
	if raw.is_empty() or _sign(raw) != sig:
		bad.append(MANIFEST)
		return bad
	var parsed = JSON.parse_string(raw.get_string_from_utf8())
	if typeof(parsed) != TYPE_DICTIONARY:
		bad.append(MANIFEST)
		return bad
	for file in parsed:
		if FileAccess.get_sha256(dir.path_join(file)) != parsed[file]:
			bad.append(file)
	return bad


func _sign(data: PackedByteArray) -> String:
	return Crypto.new().hmac_digest(HashingContext.HASH_SHA256, KEY.to_utf8_buffer(), data).hex_encode()


func save_data(path: String, value: Variant) -> bool:
	var file := FileAccess.open_encrypted_with_pass(path, FileAccess.WRITE, KEY)
	if file == null:
		return false
	file.store_buffer(var_to_bytes(value))
	file.close()
	return true


# returns null if the file is missing, edited or made with another key
func load_data(path: String) -> Variant:
	if not FileAccess.file_exists(path):
		return null
	var file := FileAccess.open_encrypted_with_pass(path, FileAccess.READ, KEY)
	if file == null:
		return null
	return bytes_to_var(file.get_buffer(file.get_length()))
'''


def harden(game_dir, out_dir, strict=False):
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest = {}
    for path in sorted(game_dir.rglob("*")):
        rel = path.relative_to(game_dir).as_posix()
        if path.is_file() and rel != "integrity.json" and path.suffix.lower() in (".pck", ".exe", ".dll", ".so", ".x86_64"):
            manifest[rel] = hashlib.sha256(path.read_bytes()).hexdigest()

    script = out_dir / "integrity.gd"
    # keep the old key on rebuilds, otherwise players lose their saves
    old = re.search(r'const KEY := "(\w+)"', script.read_text()) if script.exists() else None
    key = old.group(1) if old else secrets.token_hex(24)

    script.write_text(GD_TEMPLATE.replace("@KEY@", key).replace("@STRICT@", "true" if strict else "false"))
    # bytes, so Windows line endings can't break the signature
    raw = json.dumps(manifest, indent=2).encode()
    (out_dir / "integrity.json").write_bytes(raw)
    (out_dir / "integrity.sig").write_text(hmac.new(key.encode(), raw, hashlib.sha256).hexdigest())
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="report what can be read from an export")
    s.add_argument("target", type=Path)
    s.add_argument("--saves", type=Path, help="folder with your save files")

    h = sub.add_parser("harden", help="write integrity.gd, integrity.json and integrity.sig")
    h.add_argument("game_dir", type=Path)
    h.add_argument("--out", type=Path, default=Path("hardening"))
    h.add_argument("--strict", action="store_true", help="close the game if the check fails")

    args = parser.parse_args()
    target = args.target if args.command == "scan" else args.game_dir
    if not target.exists() or (args.command == "harden" and not target.is_dir()):
        sys.exit(f"not found or wrong type: {target}")

    if args.command == "scan":
        if args.saves and not args.saves.is_dir():
            sys.exit(f"not a folder: {args.saves}")
        report = scan(target, args.saves)
        print_report(report)
        sys.exit(1 if report["secrets"] else 0)

    manifest = harden(target, args.out, args.strict)
    print(f"Wrote {args.out}/integrity.gd, integrity.json and integrity.sig ({len(manifest)} files hashed)")
    if not manifest:
        print("Nothing to hash. Point me at the exported game folder.")


if __name__ == "__main__":
    main()
