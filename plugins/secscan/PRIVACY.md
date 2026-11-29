# Secscan plugin privacy policy

## Data the plugin uses

When you ask the skill to review an existing report, Claude reads the report you select. When you request a new scan, the local CLI reads the project directory you specify. For a Git scan, it also reads commit history. Scan reports can contain file paths, code excerpts, vulnerability findings, and Git author names and email addresses. The skill uses the CLI's default secret redaction and instructs Claude to keep credential values out of its responses.

## External services

The plugin has no server of its own. During a new scan, OSV-Scanner sends dependency identifiers such as package names, ecosystems, and versions to `api.osv.dev` to check for known vulnerabilities. Semgrep may contact `semgrep.dev` to retrieve uncached rules. The CLI disables Semgrep metrics and version checks. Reviewing an existing report does not run either scanner.

Information you provide to Claude or that Claude reads during a session is handled by Anthropic under its [Privacy Policy](https://www.anthropic.com/legal/privacy).

## Retention and deletion

The CLI saves reports to the output directory on the machine running the scan. By default, it keeps up to 20 reports per output directory and rotates older ones when a new scan finishes. This is a count limit, so reports can remain on disk until another scan rotates them or you delete them. You can remove reports by deleting their folders from the output directory. The plugin operator does not receive or store copies of these reports.
