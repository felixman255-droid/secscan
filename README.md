<div align="center">

# secscan

### One command. Six layers. A report that says what to fix first.

Finds leaked secrets, vulnerable dependencies, dangerous code, insecure infrastructure,
credentials shipped to the browser and missing Supabase RLS — **without sending your code anywhere**.

[![tests](https://github.com/felixman255-droid/secscan/actions/workflows/test.yml/badge.svg)](https://github.com/felixman255-droid/secscan/actions/workflows/test.yml)
![version](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Ffelixman255-droid%2Fsecscan%2Fmain%2F.claude-plugin%2Fplugin.json&query=%24.version&label=version&color=3fb950)
![Windows, Linux and macOS](https://img.shields.io/badge/tested_on-Windows_%7C_Linux_%7C_macOS-0078d4)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab?logo=python&logoColor=white)
[![Claude Code plugin](https://img.shields.io/badge/Claude_Code-plugin-d97757)](#install)
[![License: MIT](https://img.shields.io/badge/license-MIT-f4c430)](LICENSE)

[Português](README.pt-BR.md) · [Install](#install) · [Usage](#usage) · [What it does not cover](docs/limites.md)

</div>

**The promise is narrow and it is the whole point:** secscan never reports "clean" when a layer
did not run. If a parser breaks, a tool times out or a ruleset fails to load, the layer is marked
`FAILED` and the process exits `2`. A security scan that quietly returns zero findings is worse
than no scan at all.

| | |
|---|---|
| **Deterministic** | Same repo, same tools, same findings. No model in the loop, no tokens, no variance. |
| **Local** | Your code and secrets stay on your machine. The one network call in a scan is osv-scanner sending package names and versions to the OSV API (`--no-deps` turns it off). Semgrep runs with `--metrics off`; Trivy uses the checks bundled in the binary. |
| **Fail-closed** | Exit `2` means incomplete. CI fails. The Markdown report says so before any finding. |
| **Agent-ready** | `findings.json` with a stable schema, fingerprints and `complete: false` when a layer broke. |

## Layers

| Layer | Tool | Catches |
|---|---|---|
| Secrets | [gitleaks](https://github.com/gitleaks/gitleaks) 8.30.1 | tokens, API keys, committed passwords — working tree **and** git history |
| Dependencies | [osv-scanner](https://github.com/google/osv-scanner) 2.7.1 | CVEs in third-party libraries, with CVSS and fixed version |
| Code (SAST) | [semgrep](https://semgrep.dev) 1.187 | SQL injection, `eval`, `shell=True`, weak crypto, XSS, plus compose rules |
| Infrastructure | [trivy](https://trivy.dev) 0.76.2 | insecure Dockerfile / Kubernetes / Terraform: root user, no healthcheck |
| Client bundle | built-in | server env values embedded in `.next`/`dist`, `NEXT_PUBLIC_*` holding a secret, `service_role` JWT in the browser |
| Supabase RLS | built-in | tables created by a migration without `enable row level security`, policies with `using (true)` |

Every tool is free and pinned. Binaries are verified against the official SHA-256 before first
use. The bundle and RLS layers are pure Python: no network, no extra binary.

## Install

**Windows** (no WSL, no Docker)

```powershell
git clone https://github.com/felixman255-droid/secscan.git
cd secscan
powershell -ExecutionPolicy Bypass -File install.ps1
```

**Linux / macOS**

```bash
git clone https://github.com/felixman255-droid/secscan.git
cd secscan
bash install.sh
```

**From PyPI** (the package is `secscan-kit`, the command is `secscan`)

```bash
pipx install secscan-kit
secscan --install-tools   # gitleaks, osv-scanner, trivy and semgrep: pinned versions, SHA-256 checked
secscan --selftest
```

**As a Claude Code plugin** (2.1.275+)

```text
/plugin install secscan --marketplace felixman255-droid/secscan
```

Run the installer once inside the plugin directory. Details in [installation](docs/instalacao.md).

**Verify the install before trusting a scan** — offline, about a second:

```bash
./secscan.sh --selftest
# 12/12 passos ok
```

`--selftest` feeds the parsers with bundled real-world samples, checks every binary, the score
and the baseline round-trip. It does not measure detection quality; it proves the wiring is not
broken — which is exactly the failure mode that produces a false "clean".

## Usage

```bash
./secscan.sh                             # current folder
./secscan.sh ../my-project               # specific folder
./secscan.sh ../my-project --history     # include full git history
./secscan.sh ../my-project --changed     # only files changed since HEAD
./secscan.sh ../my-project --since origin/main
./secscan.sh . --profile vibe            # AI-generated app: fail at medium
```

```powershell
& ".\secscan.cmd" "..\my-project"
```

| Flag | Effect |
|---|---|
| `--out DIR` | output folder (default `security-report`) |
| `--history` | gitleaks scans git history **in addition to** the working tree |
| `--changed` / `--since REF` | only findings in changed files (git) |
| `--baseline FILE` | accepted findings (default `<target>/.secscanignore`) |
| `--write-baseline` | write current findings to the baseline and exit |
| `--fail-on LEVEL` | `critica`, `alta` (default), `media`, `baixa`, `nunca` |
| `--fail-on-score N` | exit `1` when the 0–100 score is below `N` |
| `--profile vibe` | fail on medium (bundle, RLS and compose rules are on by default) |
| `--fix-dry-run` | write `fix.patch` with the fixes semgrep computed — never applies it |
| `--selftest` | verify binaries and parsers offline, then exit |
| `--init` | create `.secscanignore` and a GitHub Actions workflow in the target |
| `--semgrep-config p/...` | replace the [ruleset](docs/rulesets.md); comma-separated list |
| `--exclude-rule ID` | disable a rule; the report declares it with the suppressed count |
| `--reveal-secrets` | do not redact secrets in the JSON (needed to revoke a credential) |
| `--no-secrets` `--no-deps` `--no-sast` `--no-iac` `--no-bundle` `--no-rls` | skip a layer |
| `--keep N` | how many reports to keep (default 20; `0` = all) |
| `--home` | print where the tools live |
| `-v` | stream tool output |

| Exit code | Meaning |
|---|---|
| `0` | nothing at or above `--fail-on` |
| `1` | finding at `--fail-on` (or score below `--fail-on-score`) |
| `2` | **a layer failed: the scan is incomplete** |

## Output

Each run writes to `security-report/<timestamp>/`:

| File | For |
|---|---|
| `relatorio.md` | humans: layers, scope, summary, findings, full messages, CWE/OWASP, suggested fix |
| `findings.json` | agents: stable schema (`schema_version: "1.0"`), merged findings, `complete`, `score` |
| `score.json` | CI and badges: `{score, grade, complete, threshold}` |
| `secscan.sarif` | GitHub code scanning, GitLab, Azure DevOps |
| `fix.patch` | optional: unified diff of suggested fixes (`--fix-dry-run`) |
| `gitleaks.json`, `osv.json`, `semgrep.json`, `trivy.json` | raw evidence |

The same issue found by two tools is **one** item. A JWT flagged by gitleaks, semgrep and the
bundle layer appears once, with `"tools": ["bundle", "gitleaks", "semgrep"]` — otherwise the count
at the top stops meaning "how many problems exist".

### Score

`score = 100 - 25×critical - 10×high - 3×medium - 1×low`. Deterministic, no model.
A failed layer caps the score at 49: an incomplete scan cannot look good.

| Grade | Score |
|---|---|
| A | 90–100 |
| B | 80–89 |
| C | 70–79 |
| D | 60–69 |
| F | 0–59 |

README badge (shields.io endpoint):

```markdown
![secscan](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/USER/REPO/main/secscan-badge.json)
```

Write `secscan-badge.json` from `score.json` in CI — see [examples/badge.json](examples/badge.json):

```bash
python - <<'PY'
import json
d = json.load(open("security-report/latest/score.json"))
print(json.dumps({"schemaVersion": 1, "label": "secscan",
                  "message": f"{d['score']} ({d['grade']})",
                  "color": "brightgreen" if d["score"] >= 80 else
                           "orange" if d["score"] >= 60 else "red"}))
PY
```

## CI

Drop-in composite action:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v5
    with: { fetch-depth: 0 }        # --history needs it
  - uses: felixman255-droid/secscan@main
    id: secscan
    with:
      fail-on: high
      fail-on-score: 70
  - uses: github/codeql-action/upload-sarif@v3
    if: always()
    with:
      sarif_file: ${{ steps.secscan.outputs.sarif }}
```

`--init` writes a complete workflow (with SARIF upload) into the target project. There is also a
[pre-commit hook](.pre-commit-hooks.yaml) that scans only changed files.

## What it does not do

- **No LLM verification.** Findings are not ranked by an AI and a snippet is not proven
  exploitable. That is a deliberate trade: deterministic and private beats fluent and unverifiable.
  If you want a model to reason over the findings, feed it `findings.json`.
- **No exploit, no network scan.** This is static analysis of your own code.
- **No `docker-compose` via Trivy.** Trivy 0.76 does not scan compose; secscan ships structural
  semgrep rules for `privileged`, `docker.sock`, `host network` and `user: root`. They do not
  resolve anchors or `extends`.
- **No deep taint tracking.** Semgrep community rules, not Semgrep Pro / CodeQL. For data-flow
  proofs, run those too.
- **No `.env` values in the bundle without a build.** The bundle layer reads `.env` and searches
  `.next`/`dist`; if there is no build output, it can only see public env literals in source.
- **No translated prose yet.** `relatorio.md` is written in Portuguese. `findings.json` is
  language-neutral: English keys, `severity_en` (`CRITICAL`/`HIGH`/...), stable `category` slugs.

Full list: [limits](docs/limites.md).

## Silencing noise: four levels

| Level | Mechanism | Scope | Appears in the report |
|---|---|---|---|
| 1. Line | `# nosemgrep: <id>` | one point in the code | no |
| 2. Path | `.semgrepignore` | directories, in semgrep | warning under **Scope** |
| 3. Rule | `--exclude-rule <id>` | one rule, whole project | **Disabled rules**, with count |
| 4. Finding | `.secscanignore` (baseline) | one judged finding | **Accepted by baseline** |

Baseline fingerprints do not include line numbers, so moving code does not resurrect a finding.
Read [baseline and suppression](docs/baseline-e-supressao.md) before accepting anything.

## Documentation

| Page | Content |
|---|---|
| [Installation](docs/instalacao.md) | hash verification, offline use, agent compatibility |
| [Baseline and suppression](docs/baseline-e-supressao.md) | fingerprints, the three triage buckets, first run |
| [Rulesets](docs/rulesets.md) | detected stacks, switching rulesets, compose |
| [Limits](docs/limites.md) | what is not covered, severities, sensitive data |
| [Development](docs/desenvolvimento.md) | tests, project contract, CI |
| [Pitfalls](docs/armadilhas.md) | tool behaviours that must not regress |
| [Demo script](docs/demo.md) | 40-second recording script |
| [Case files](docs/trophy-case.md) | six reproducible examples, with the output |
| [Distribution](docs/distribution.md) | where secscan is listed and how to add it |

The reference pages above `docs/limites.md` … `docs/armadilhas.md` are written in Portuguese;
`README.md`, `SKILL.md`, `SECURITY.md` and the three pages added in 1.2.0 are in English.

## Authorized use

Scan code you own or have written permission to test. Testing third-party systems without
permission is a crime in Brazil (Law 12.737/2012) and most jurisdictions.

## License

MIT. See [LICENSE](LICENSE).
