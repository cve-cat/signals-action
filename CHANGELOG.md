# Changelog

Versions follow semantic versioning. The `v1` tag always points at the latest
1.x release; pin a full commit SHA if you want to review every update.

## 1.0.1 - 2026-12-17

- Shorter action description, to fit the GitHub Marketplace limit of 125
  characters. No change in behaviour.

## 1.0.0 - 2026-12-17

First release.

- Reads osv-scanner, Snyk, Trivy and Grype JSON, SARIF, CycloneDX, Dependabot
  alerts from the GitHub API, and plain lists of IDs; `format: auto` tells
  them apart.
- Matches CVE and GHSA IDs against https://cve.cat/v1/signals.json by risk
  label, CISA KEV listing and cve.cat rating.
- Annotations, a job summary table, and the outputs `count`, `ids` and `report`.
- `mode: warn` to report without failing; `on-unavailable` to choose what
  happens when the index can't be fetched; `signals-url` and `signals-file`
  for a mirror.
