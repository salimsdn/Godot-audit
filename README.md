# godot-audit

I made this because most anti reverse engineering tools are built for Unity, Unreal or big Windows binaries, and I couldn't find much for Godot. It's a small script that tells you what someone could easily read from your exported game.
Since im a video game dev working on a Grand strategy game on godot for a year now, my game genre is the most pirated genre out there and there isnt much done to stop it.

It checks for:

- plain `.gd` scripts left in the pck
- API keys, tokens and webhooks
- save files stored as plain JSON

It can also generate an `integrity.gd` autoload that checks your build against a signed list of SHA-256 hashes and writes encrypted save files.

Python 3.8+, no dependencies.

## Usage

    python godot_audit.py scan path/to/export
    python godot_audit.py scan game.pck --saves path/to/saves
    python godot_audit.py harden path/to/export --out hardening

`scan` exits with code 1 if it finds a possible secret, so you can use it in CI.

After `harden`:

1. Copy `hardening/integrity.gd` into your project and add it as an autoload called `Integrity`.
2. Export your game.
3. Run `harden` again on the export (same `--out`, the key is kept).
4. Ship `integrity.json` and `integrity.sig` next to the executable.

Add `--strict` to both `harden` runs if the game should close when the check fails. By default it only logs a warning.

Saving and loading:

    Integrity.save_data("user://slot1.sav", {"gold": 50})
    var data = Integrity.load_data("user://slot1.sav")  # null if edited

Don't commit your generated `hardening/` folder. It has your key in it.

## What it doesn't do

The key is inside your game. Anyone who digs it out can read and edit saves and sign a new file list, or just remove the check. Real secrets belong on a server.

Encrypted files and compressed `.gdc` scripts aren't scanned, and the report says so. Key detection is pattern matching, so expect misses and some false positives.

Godot 4 and desktop exports are the target. The pck parser is tested on files built by the test script, not yet on a wide range of real exports. The GDScript hasn't been run in the engine yet. Bug reports are welcome.

## Going further

Turn on PCK encryption in Godot so the key and your scripts are harder to get at. It needs export templates compiled with your own key, see the Godot docs. Anything that really matters, like online scores or purchases, should be checked on a server.

## Please

Only use this on your own games or ones you have permission to test. It doesn't decrypt or bypass anything.

Not affiliated with the Godot project.

## Tests

    python -m unittest
