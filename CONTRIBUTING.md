# Contributing

[← README](README.md)

This project has one hard rule: **a scan that cannot run must never look clean.** A patch that
makes an incomplete scan exit `0`, or that swallows a parser error, will be rejected regardless
of how small it is.

## Setup

```bash
git clone https://github.com/felixman255-droid/secscan.git
cd secscan
bash install.sh          # Linux / macOS
```

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1   # Windows
```

The installer fetches the pinned binaries into `bin/` and creates `.venv/` with semgrep. Nothing
is installed system-wide.

Prove the install before changing anything:

```bash
./secscan.sh --selftest        # expect "12/12 passos ok"
```

## Tests

The whole suite (about a minute, no network after the first install):

```bash
.venv/bin/python -m unittest discover -s tests        # Linux / macOS
```

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests  # Windows
```

Rules:

- **Write the test first and run it red** before the implementation. A test that passes before
  the change proves nothing.
- Every bug fix gets a regression test that fails on the old code.
- The four parsers (`parse_gitleaks`, `parse_osv`, `parse_semgrep`, `parse_trivy`) are pinned to
  the JSON shape of a specific tool version. Their tests must stay green; changing a pinned
  version without revalidating the parser is how a false "clean" ships.
- Prefer testing the input class the new code accepts, including the fallback branch, not only
  the happy path from the example.
- `--selftest` samples live in `examples/selftest/`. If a parser gains a field, add it to the
  sample and assert it.

## Code conventions

- Python 3.11+, standard library only in `secscan.py`. No dependency may be added to the core.
- **Console output is ASCII** (`SEV_DISPLAY`). The Windows console is not UTF-8 and accented
  output turns into mojibake there. Accents are allowed in `relatorio.md` (UTF-8 file) and in
  comments/docstrings.
- Keep paths relative to the target in findings; normalize `\` to `/` before comparing.
- A new layer must return the same tuple as the others: `(findings, status, message, seconds)`,
  and must declare its exclusions in `scope_lines`.
- Findings are dicts with `tool`, `rule`, `sev`, `title`, `message`, `cwe`, `owasp`,
  `category`, `path`, `line`, `detail`, `pkg`, `snippet`, `fix`, `fix_kind`.
- A new finding must survive `categorize`, `merge_findings`, `build_sarif` and
  `build_findings_json` without special-casing downstream.
- Never execute anything derived from the target. Build the existing argument lists; do not use
  `shell=True`.
- Do not apply fixes. `--fix-dry-run` writes a patch and stops there.

## Adding a layer

1. Add the tool name to `TOOLS` (SARIF iterates it).
2. Implement `scan_<layer>(target, root, verbose)` returning the four-tuple.
3. Add a `--no-<layer>` flag and a line in `scope_lines`.
4. Add the category slug and label in `CATEGORY_LABEL` / mapping.
5. Wire it in `main()`, including the fail-closed status on a broken parser.
6. Tests: one finding, one clean case, one broken-tool case, one merge case.

## Adding a rule of your own

Project-specific semgrep rules belong in the target repository, not here. Point the scan at
them:

```bash
./secscan.sh . --semgrep-config ./my-rules.yml
```

If the rule is broadly useful, it belongs upstream in the semgrep registry, not in this repo.
The only rules shipped here are the structural compose rules (`examples/compose-rules.yml`),
because trivy 0.76 does not scan compose at all.

## Docs

- English README: `README.md`; Portuguese: `README.pt-BR.md`. Keep both in sync at the level of
  flags and behaviour — wording may differ.
- `docs/limites.md` is the authoritative list of what is **not** covered. If a limitation
  changes, update it in the same PR. An optimistic README with a stale limits page is how users
  learn to distrust the tool.
- `AGENTS.md` is the contract for coding agents; keep it aligned with the code.
- `CHANGELOG.md`: add an entry under `Unreleased`, and bump `.claude-plugin/plugin.json` when
  releasing.

## Commits and PRs

- Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `chore:`), imperative, English or
  Portuguese — the history has both; match the area you touch.
- One behaviour per PR. A parser change and a README rewrite in the same PR cannot be reviewed
  safely.
- PR body: what breaks without the patch, how you proved it (the red test output), and what the
  full suite returned.
- If the change affects output (`relatorio.md`, `findings.json`, SARIF), include a snippet of the
  before/after.

## Releases

1. Full suite green, `--selftest` green.
2. `CHANGELOG.md` entry with the date.
3. Bump `version` in `.claude-plugin/plugin.json` (the README badge reads it).
4. Tag `vX.Y.Z`, push, create the GitHub release with the changelog section.
