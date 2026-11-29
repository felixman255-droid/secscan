# secscan

Review a local security audit for your source code. secscan combines secret scanning, dependency vulnerability checks, static analysis and infrastructure configuration checks into one report. The skill explains which checks completed, prioritizes actionable findings and summarizes fixes without exposing credentials.

Use `/secscan:secscan` with a local report or an authorized project path. Reviewing an existing report requires no CLI. Running a new scan requires a local secscan installation. See the [secscan setup guide](https://github.com/felixman255-droid/secscan/blob/main/docs/instalacao.md) for manual setup.

## Data handling

See [Privacy](https://github.com/felixman255-droid/secscan/blob/claude-directory/plugins/secscan/PRIVACY.md) for what the plugin reads, what gets sent to external services, and how to remove local reports.

The CLI reads the selected source tree and, for Git scans, the commit history. Local reports can include file paths, findings and commit metadata such as author names and email addresses. Secret values are redacted by default. The CLI keeps the latest 20 reports per output directory by default, rotating them by count when a scan finishes.

For new scans, OSV-Scanner queries `api.osv.dev` with dependency identifiers, including package names, ecosystems and versions, to check for known vulnerabilities. Semgrep may contact `semgrep.dev` to retrieve uncached rules. The CLI disables Semgrep metrics and version checks. Reviewing an existing report does not invoke these scanners. The plugin has no separate backend that receives or retains data from Claude.
