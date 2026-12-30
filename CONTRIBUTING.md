# Contributing

Thanks for helping improve Godot Audit. Focused changes with reproducible
examples are easiest to review.

## Set up and test

Use Python 3.8 or newer and OpenSSL on `PATH` for tests that exercise
`harden`. Scanning itself has no third-party dependencies.

```bash
python -m unittest -v
```

## Issues and pull requests

- For bugs, include your operating system, Python version, Godot version if
  relevant, exact reproduction steps, and sanitized output.
- Never attach real secrets, private keys, generated `hardening/` contents,
  private game exports, or player save data.
- Add or update tests for behavior changes, and keep README instructions in
  sync with supported behavior.
- Explain the problem, the approach, and the test results in your pull request.

## Project boundaries

The tool is intended to inspect games you own or have permission to assess. It
is not DRM or anti-cheat, and should not claim to make client-side data
tamper-proof. Keep reports useful without exposing full secret values.
