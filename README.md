# godot-audit

I made this because most anti reverse engineering tools are built for Unity, Unreal or big Windows binaries, and I couldn't find much for Godot. It's a small script that tells you what someone could easily read from your exported game.
Since im a video game dev working on a Grand strategy game on godot for a year now, my game genre is the most pirated genre out there and there isnt much done to stop it.

It checks for:

- plain `.gd` scripts left in the pck
- API keys, tokens and webhooks
- save files stored as plain JSON

You can also point `scan` at your project folder before you export, to catch keys before they end up in a build.

`harden` generates:

- `integrity.gd`, an autoload that checks your build against a list of SHA-256 hashes signed with your private key. It also flags added DLLs, packs or an `override.cfg`.
- encrypted save and load functions that keep a `.bak` of the previous save
- `guarded.gd`, for numbers like gold that you don't want found easily with a memory scanner

Python 3.8+ and no Python packages. `harden` needs `openssl` on your PATH (on Windows it comes with Git, use Git Bash).

## Usage

    python godot_audit.py scan path/to/export
    python godot_audit.py scan game.pck --saves path/to/saves
    python godot_audit.py harden path/to/export --out hardening

`scan` exits with code 1 if it finds a possible secret, so you can use it in CI.

After `harden`:

1. Copy `hardening/integrity.gd` into your project and add it as an autoload called `Integrity`.
2. Export your game.
3. Run `harden` again on the export (same `--out`, the keys are kept).
4. Ship `integrity.json` and `integrity.sig` next to the executable.

Use `--strict` if the game should close when the check fails. By default it only logs a warning and lists the files in `Integrity.failed_files`, so you can react however you like.

`--tag tester07` bakes a label into `Integrity.BUILD_TAG`. Give each tester their own export and a leaked copy can be traced, as long as nobody edits the label out.

`--strict` and `--tag` have to be on the run that makes the `integrity.gd` you copy into the project.

Guarded numbers (copy `guarded.gd` into your project):

    var gold := Guarded.new(500)
    gold.set_value(gold.get_value() - 100)
    if gold.tampered: print("someone edited memory")

Saving and loading:

    Integrity.save_data("user://slot1.sav", {"gold": 50})
    var data = Integrity.load_data("user://slot1.sav")  # null if edited

Don't commit your generated `hardening/` folder. It has your save key and `private.pem` in it. Back it up somewhere safe, and never ship `private.pem`.

## What it doesn't do

The save key is inside your game, so anyone who digs it out can read and edit saves. They can't sign a new file list without your private key, but they can still patch the check out. Guarded numbers only slow down simple memory scanning. Real secrets belong on a server.

Encrypted files aren't scanned. Compressed `.gdc` scripts need Python 3.14+ or the `zstandard` package, otherwise they're skipped. The report lists what was skipped. In compiled scripts variable names are scrambled, so only keys with a known format are likely to be found. Key detection is pattern matching, so expect misses and some false positives.

Godot 4 is the target. `harden` is meant for Windows and Linux exports and won't work on macOS yet. The pck parser is tested on files built by the test script, not yet on a wide range of real exports. The GDScript hasn't been run in the engine yet. Bug reports are welcome.

## Going further

Turn on PCK encryption in Godot so the key and your scripts are harder to get at. It needs export templates compiled with your own key, see the Godot docs. Anything that really matters, like online scores or purchases, should be checked on a server.

## Please

Only use this on your own games or ones you have permission to test. It doesn't decrypt or bypass anything.

Not affiliated with the Godot project.

## Tests

    python -m unittest
