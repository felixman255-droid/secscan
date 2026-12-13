# Demo: 40-second recording script

[← README](../README.md)

Goal: show the one thing the other scanners do not — **a scan that admits when it is
incomplete** — in under a minute, without a terminal full of setup.

## Before recording

1. A project with one real problem of each kind, or the fixture used in development:
   SQL injection, `shell=True`, a fake AWS key, a `service_role` JWT, a root `Dockerfile`
   and `privileged: true` in compose.
2. Install once: `bash install.sh` (or `install.ps1`).
3. Warm the caches: run the scan once, then delete its report. The first semgrep run downloads
   rulesets and blows the 40-second budget.
4. Terminal at 120×30, dark theme, font 16+. Close notifications.
5. Record the whole screen; crop to the terminal in the editor.

## Script (voice-over in bold)

| Time | On screen | Say |
|---|---|---|
| 0–4 s | `./secscan.sh ../fixture` | **"One command, six layers, your code stays on your machine."** |
| 4–12 s | layers scroll by, then the score | **"Secrets, dependencies, code, infrastructure — plus two layers the others skip: what leaks into the browser bundle and whether Supabase RLS is on."** |
| 12–22 s | summary table, then the top finding | **"Ten findings, merged: the same JWT seen by three tools is one item, not three."** |
| 22–30 s | open `relatorio.md` at the finding detail | **"Each one has the file, the line, CWE, OWASP and what to do. A committed secret is revoked, not deleted."** |
| 30–36 s | run with a layer broken (rename `bin/trivy`) | **"And if a tool breaks? Exit 2. The report says the scan is incomplete — it never says clean."** |
| 36–40 s | README, install line | **"Free, local, pinned. Link below."** |

## What not to show

- The first run (ruleset download). It is real, but it is 4 minutes of nothing.
- A wall of JSON. `findings.json` is for the agent, not for the video.
- A real secret from a real repository. Use the fixture.
- `--reveal-secrets`. Never on camera.

## Copy for the post

> Every AI security scanner tells you "0 issues". Ask it what it did when semgrep crashed.
>
> secscan exits 2 and prints **INCOMPLETE** — because a scan that fails silently is worse than
> no scan.
>
> 6 layers, local, deterministic, MIT.

Attach the 40-second clip, not a screenshot of the score. The score is the least interesting
part; the fail-closed behaviour is the hook.
