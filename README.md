# <img src="assets/godot-audit-logo.svg" alt="" width="56" valign="middle"> Godot Audit

[![Tests](https://github.com/salimsdn/Godot-audit/actions/workflows/tests.yml/badge.svg)](https://github.com/salimsdn/Godot-audit/actions/workflows/tests.yml)
![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-3776AB?logo=python&logoColor=white)
![Zero dependencies](https://img.shields.io/badge/scan-zero%20dependencies-brightgreen)

**Inspect what a Godot game export may reveal.** Godot Audit scans `.pck` files,
Godot executables with embedded packs, and project folders for readable scripts,
likely hardcoded secrets, and plain JSON saves. It can also generate optional
integrity-checking and save-handling GDScript helpers.

> This is a lightweight inspection aid, not DRM, anti-cheat, or a substitute
> for server-side validation. Use it only on games you own or have permission
> to assess.

## How it works

![Diagram showing Godot Audit scanning game exports for readable content, likely secrets, and JSON saves, with an optional hardening workflow](assets/godot-audit-overview.svg)

## Quick start

Requires Python 3.8 or newer. Scanning uses only the Python standard library.

```bash
python godot_audit.py scan path/to/export
python godot_audit.py scan game.pck --saves path/to/saves
```

The scanner reports plain `.gd` scripts, recognized secret patterns, JSON save
files, and content it could not inspect. It exits with status `1` when it finds
a possible secret, so it can be used as a CI check. Secret values are masked in
the report.

## Generate optional hardening helpers

The `harden` command creates an integrity autoload, a signed manifest, and a
helper for guarded values. It requires OpenSSL on `PATH`.

```bash
python godot_audit.py harden path/to/export --out hardening
```

1. Copy `hardening/integrity.gd` and, if needed, `hardening/guarded.gd` into
   your Godot project.
2. Add `integrity.gd` as an autoload named `Integrity`, then export the game.
3. Run `harden` again against the exported files, using the same output folder.
4. Ship `integrity.json` and `integrity.sig` beside the game executable. Keep
   `private.pem` secret and never ship it.

Use `--strict` to make the generated autoload close the game when verification
fails, or `--tag tester07` to label a build. Pass these options on the run that
generates the script you copy into your project.

```bash
python godot_audit.py harden path/to/export --out hardening --strict --tag tester07
```

## What it checks

- Plain `.gd` scripts and readable strings in supported pack contents.
- Common key and token formats, including API keys, webhooks, and private-key
  headers. Detection is pattern-based and can miss secrets or report false
  positives.
- JSON-formatted `.json`, `.save`, `.sav`, and `.dat` files in the game folder,
  or in a directory passed with `--saves`.
- Integrity hashes for game files and `override.cfg`; the manifest is signed
  with a locally generated RSA key.

To keep saves safe across rebuilds, the generated helpers reuse the save
encryption key already present in `integrity.gd`. Back up the generated
`hardening/` directory securely: it contains `private.pem` and the save key.
Do not commit it.

## Security limits

The signing key protects the manifest from undetected edits; it does not make
the client tamper-proof. The game contains the save-encryption key, and a
determined attacker can inspect or patch client-side checks. `Guarded` values
only slow simple memory searches. Keep valuable secrets, online scores, and
purchase decisions on a server.

Encrypted pack entries are skipped. Compressed `.gdc` scripts require Python
3.14+ or the optional `zstandard` package to inspect; skipped files are listed
in the report. The parser and generated GDScript have not been validated across
a wide range of real exports and Godot versions. Godot 4 is the target;
hardening is intended for Windows and Linux exports, not macOS.

## Development

Run the test suite with Python's built-in test runner:

```bash
python -m unittest -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and contribution guidance.

## License

MIT. See [LICENSE](LICENSE).
