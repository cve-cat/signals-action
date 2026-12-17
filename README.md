# Signals by cve.cat

Your scanner finds hundreds of known vulnerabilities in your dependencies. A
few of them are being exploited right now. This action finds those few.

It reads your scanner's output, matches every CVE and GHSA ID against the
[cve.cat signals index](https://cve.cat/feeds/#schema-signals), and fails the
build (or just warns) when a dependency has a vulnerability that is:

- labelled **Active** or **Widespread** by cve.cat (exploitation going on now),
- listed in **CISA KEV**, or
- optionally, rated high enough by a cve.cat summary.

Each match becomes an annotation and a row in the job summary, with its risk
score, EPSS, KEV date, who reports the exploitation, and a link to its cve.cat
page.

## Quick start

This uses your repository's Dependabot alerts, so there is nothing to install:

```yaml
name: exploited dependencies
on:
  pull_request:
  schedule:
    - cron: "0 7 * * *"

permissions:
  contents: read
  vulnerability-alerts: read

jobs:
  signals:
    runs-on: ubuntu-latest
    steps:
      - name: Dependabot alerts
        env:
          GH_TOKEN: ${{ github.token }}
        run: gh api --paginate "repos/$GITHUB_REPOSITORY/dependabot/alerts?state=open&per_page=100" > alerts.json
      - uses: cve-cat/signals-action@v1
        with:
          findings: alerts.json
```

Dependabot alerts must be turned on for the repository.

## With your scanner

Run the scanner as you do now, write its JSON to a file, and let the scanner
step pass (`|| true`): this action decides what fails.

```yaml
      # osv-scanner
      - run: osv-scanner scan source -r --format json . > osv.json || true
      # Snyk
      - run: snyk test --all-projects --json > snyk.json || true
        env:
          SNYK_TOKEN: ${{ secrets.SNYK_TOKEN }}
      # Trivy
      - run: trivy fs --format json --output trivy.json .
      # Grype
      - run: grype dir:. -o json > grype.json || true

      - uses: cve-cat/signals-action@v1
        with:
          findings: |
            osv.json
            snyk.json
```

| `format` | Reads |
|---|---|
| `auto` (default) | Works out each file's format from its contents |
| `osv` | osv-scanner JSON: each vulnerability's ID and aliases |
| `snyk` | Snyk CLI JSON (`snyk test --json`, one project or `--all-projects`) |
| `trivy` | Trivy JSON |
| `grype` | Grype JSON, related vulnerabilities included |
| `sarif` | SARIF 2.1 from any tool: rule IDs, names and properties of the rules that fired |
| `cyclonedx` | A CycloneDX SBOM or VEX with a `vulnerabilities` list |
| `github` | Dependabot alerts from the GitHub REST API |
| `ids` | Plain text: every CVE and GHSA ID in the file |

Any other tool works if it can export SARIF or a list of IDs. Snyk's own JSON
is better than its SARIF, which often doesn't name the CVE. When `auto` can't
recognise a JSON file, it takes every ID in it, including IDs that appear only
in descriptions, and warns you; set `format` to avoid that.

## Inputs

| Input | Default | |
|---|---|---|
| `findings` | (required) | Paths to scanner output, one per line. Globs work. |
| `format` | `auto` | See the table above. |
| `min-label` | `active` | Lowest cve.cat risk label that matches: `reported`, `confirmed`, `active`, `widespread`, or `none`. |
| `kev` | `true` | A CISA KEV listing matches on its own. |
| `min-rating` | `none` | Lowest cve.cat summary rating that matches on its own: `low`, `medium`, `high`, `critical`, or `none`. |
| `mode` | `fail` | `fail` fails the step on any match; `warn` only reports. |
| `signals-url` | `https://cve.cat/v1/signals.json` | Where to download the index, for example your own mirror. |
| `signals-file` | | An index already on disk, used instead of downloading. |
| `on-unavailable` | `warn` | When the index can't be fetched or read: `warn` skips the check with a warning, `fail` fails the step. |
| `max-age-hours` | `48` | Warn when the index is older than this. |

The risk labels and the risk score are explained at
[cve.cat/about/#risk](https://cve.cat/about/#risk). To be stricter than the
defaults, use `min-label: confirmed` or `min-rating: critical`.

## Outputs

| Output | |
|---|---|
| `count` | How many IDs matched. |
| `ids` | The matching IDs, separated by spaces. |
| `report` | Path to a JSON file with each match's signals and link, for your own ticketing or chat step. |

```yaml
      - id: signals
        uses: cve-cat/signals-action@v1
        with:
          findings: osv.json
          mode: warn
      - if: steps.signals.outputs.count != '0'
        run: jq '.hits[] | {id, label, kev_added, url}' "${{ steps.signals.outputs.report }}"
```

## What it sends, and what if cve.cat is down

The action downloads one public file, the signals index (about 2 MB, 220 KB
compressed), with the user agent `cvecat-signals-action/<version>`. Your
findings never leave the runner: the matching happens locally, so cve.cat
can't learn what you depend on.

cve.cat is run by one person, with no service-level agreement. If the index
can't be downloaded, the action warns and lets the build pass, unless you set
`on-unavailable: fail`. To depend on it less, mirror the file on a schedule
(it is rebuilt several times a day) and point `signals-url` at your copy, or
download it yourself and pass `signals-file`. The action warns when the index
is more than `max-age-hours` old.

## Versions and updates

Use `@v1` to get fixes and new formats as they ship, or pin a full commit SHA
and let Dependabot propose each update:

```yaml
# .github/dependabot.yml
version: 2
updates:
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
```

Changes are listed in [CHANGELOG.md](CHANGELOG.md). Breaking changes get a new
major version; `v1` keeps working.

## Data and licence

The action is MIT licensed. The data it reads keeps its own terms, listed at
[cve.cat/terms](https://cve.cat/terms/#license): cve.cat's own ratings are
CC BY 4.0, and the index includes data from CISA, ENISA, FIRST (EPSS),
VulnCheck KEV and CIRCL. If you republish matches outside your organization,
credit cve.cat and keep the VulnCheck KEV label.

## Security

See [SECURITY.md](SECURITY.md).
