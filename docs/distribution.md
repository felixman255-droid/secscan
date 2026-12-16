# Distribution: where secscan is listed

[← README](../README.md)

Principle: do not mass-submit on day one. Each listing has its own audience and its own rules;
a rejected submission is harder to undo than a late one. Ship, get one real user, then submit.

## 1. Claude Code plugin marketplace (own repo)

Already done: `.claude-plugin/plugin.json` + `marketplace.json` in this repository.

```text
/plugin marketplace add felixman255-droid/secscan
/plugin install secscan@secscan
```

The install flow is the shortest path from "saw the README" to "ran a scan". Keep the plugin
version in sync with `CHANGELOG.md`; the badge reads `plugin.json`.

## 2. GitHub topics and repository metadata

Set these in **About** (they drive GitHub search and topic pages):

- Description: `Deterministic, local security scan: secrets, CVEs, SAST, IaC, client-bundle leaks and Supabase RLS. Fails closed.`
- Topics: `security`, `sast`, `secrets-detection`, `vulnerability-scanner`, `devsecops`,
  `semgrep`, `gitleaks`, `trivy`, `osv-scanner`, `claude-code-plugin`, `supabase`, `rls`

A repository with topics and a description is eligible for the topic pages; without them it is
invisible to everyone who browses rather than searches.

## 3. Curated lists (submit as a PR, one at a time)

Candidates, in order of fit. Check the current contribution rules before opening a PR — most
require the tool to be actively maintained and to fit the list's scope exactly.

| List | Angle | Notes |
|---|---|---|
| `awesome-security` | general security tooling | crowded; lead with fail-closed + local |
| `awesome-devsecops` | CI integration | lead with the composite action and SARIF |
| `awesome-static-analysis` | SAST category | must describe it as a wrapper, not a new engine |
| `awesome-claude-code` | plugin ecosystem | lead with `/plugin install` |
| `awesome-supabase` | RLS layer | the RLS check is the differentiator here |
| `awesome-nodejs-security` / `awesome-python-security` | bundle layer / SAST | only if the list accepts external tools |

Do **not** submit to lists that require "unique detection engine" or a benchmark you cannot
reproduce. secscan composes pinned tools; that is the design, not a weakness, but it fails some
lists' inclusion criteria.

## 4. Package indexes

- **PyPI**: published as `secscan-kit` (see the PyPI section below). The package ships only
  `secscan.py`; nothing is downloaded at install or at scan time. The scanners are fetched only
  when the user runs `secscan --install-tools`, pinned and SHA-256 verified, so there is no
  silent download.
- **Homebrew**: possible via a tap (`brew install felixman255-droid/tap/secscan`). Needs a
  formula that runs `install.sh`; not done.
- **Docker**: deliberately not offered. The selling point is "no container, no daemon, works on
  Windows without WSL". A Docker image would undercut it.

## 5. Launch posts

| Channel | Format | Hook |
|---|---|---|
| r/netsec | technical write-up, no marketing | "What your scanner does when semgrep crashes" |
| r/ClaudeAI / r/ClaudeCode | plugin + demo clip | "A security plugin that refuses to say clean" |
| Hacker News (Show HN) | title + first comment with the design trade-offs | fail-closed + deterministic |
| dev.to / Hashnode | tutorial: scan a Lovable app in 60 s | bundle + RLS layers |
| LinkedIn | 40-second clip + the score | "AI-generated apps ship service_role keys" |

Post the **demo clip** (`docs/demo.md`), not a screenshot of a green report. The interesting
claim is the incomplete-scan behaviour, and it needs motion to land.

## 6. What to measure

- installs (plugin marketplace + clone count),
- scans that reach `findings.json` (a proxy for "actually used"),
- issues that report a false "clean" — the only bug class that matters for trust,
- stars are lagging; do not optimize for them.

## 7. What not to do

- Do not claim "better than Semgrep/CodeQL". It is a wrapper with a trust contract.
- Do not publish a benchmark against other scanners without a reproducible harness.
- Do not submit the same text to five lists in one day; tailor the angle per audience.

## PyPI

O pacote se chama `secscan-kit` e instala o comando `secscan`:

```bash
pipx install secscan-kit   # ou: pip install secscan-kit
```

A publicação é automática por **Trusted Publishing** (OIDC, sem token): ao criar uma
release no GitHub, `.github/workflows/publish.yml` confere que a tag bate com a versão do
`pyproject.toml`, roda os testes, constrói sdist e wheel e publica no PyPI.

Para lançar uma versão:

1. Atualize `version` no `pyproject.toml` e a entrada do topo do `CHANGELOG.md` (o teste
   `tests/test_packaging.py` reprova se divergirem).
2. Crie a release no GitHub com a tag `v<versão>` (ex.: `v1.2.1`).
3. Aprove o job `publish` no environment `pypi`.

O pacote do PyPI traz só o `secscan.py`. Os scanners vêm de `secscan --install-tools`, que
baixa gitleaks, osv-scanner e trivy em versões fixas com o SHA-256 conferido antes de gravar,
e instala o semgrep num venv isolado. `secscan --home` mostra a pasta de dados (`bin/` e
`.venv/` ficam dentro dela, não no `site-packages`). A tabela de versões e hashes em
`secscan.py` espelha `install.sh` e `install.ps1`; `tests/test_install_tools.py` compara as três
fontes e reprova se divergirem. Ao trocar a versão de um scanner, atualize os três lugares.
