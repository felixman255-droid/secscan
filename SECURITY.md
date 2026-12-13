# Security policy

## Reporting a vulnerability in secscan

Do **not** open a public issue for a vulnerability in secscan itself.

Use GitHub's private advisory form:
**https://github.com/felixman255-droid/secscan/security/advisories/new**

Include:

- affected version (the `version` in `.claude-plugin/plugin.json`, or the commit),
- operating system and Python version,
- a minimal reproduction: command line, target layout, and the output you got,
- what you expected instead.

You will get an acknowledgement within 7 days. If the report is valid, the fix ships in a patch
release and the advisory is published after users have had time to update. Credit is given
unless you ask otherwise.

## Scope

In scope:

- **False "clean".** A scan that exits `0` while a layer did not actually run. This is the
  highest-severity class of bug in this project: it is the exact failure the tool exists to
  prevent.
- **Command injection through the target.** A file name, path or repository content that makes
  secscan execute something it should not.
- **Secret disclosure beyond the documented behaviour.** Secrets must be redacted in JSON unless
  `--reveal-secrets` is passed, and must never be sent over the network.
- **Baseline bypass.** A crafted finding that becomes invisible without appearing under
  "Accepted by baseline".
- **Installer integrity.** A binary accepted without matching the pinned SHA-256.

Out of scope:

- A scanner missing a vulnerability class it does not claim to cover (see
  [limits](docs/limites.md)).
- False positives from upstream rules. Report those to semgrep/trivy/gitleaks; in secscan use
  `--exclude-rule` or the baseline.
- Vulnerabilities in the scanned project. That is the user's finding, not ours.
- Running secscan against systems you do not own. See "Authorized use" in the README.

## How secscan handles your data

- No telemetry and no analytics. One network call during a scan: osv-scanner sends package names
  and versions to the OSV API (`--no-deps` turns it off). Semgrep runs with `--metrics off`;
  trivy uses the checks bundled in the binary.
- Reports are written only to the `--out` directory.
- Secrets are redacted in JSON by default (`"Secret": "REDACTED"`). With `--reveal-secrets`, the
  report directory gets a `SENSIVEL.txt` marker and only the newest report is kept.
- `security-report/` is in `.gitignore`.

## Authorized use

Scan code you own or have written permission to test. Testing third-party systems without
permission is a crime in Brazil (Law 12.737/2012) and most jurisdictions.
