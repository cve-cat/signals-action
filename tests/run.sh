#!/usr/bin/env bash
# Runs check.sh against the fixtures and checks exit codes, outputs and
# annotations. No network: every case uses a local signals file.
# Usage: bash tests/run.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
fx=tests/fixtures
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The fixture index, made fresh so the staleness warning stays quiet.
jq --arg now "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '.generated_at = $now' \
  "$fx/signals.json" > "$work/signals.json"
jq '.generated_at = "2020-01-01T00:00:00Z"' "$fx/signals.json" > "$work/stale.json"

pass=0; fail=0
# case NAME EXPECTED_EXIT EXPECTED_COUNT [VAR=value ...]
case_() {
  name=$1 want_rc=$2 want_count=$3; shift 3
  : > "$work/out"; : > "$work/summary"
  env -i PATH="$PATH" HOME="${HOME:-/}" RUNNER_TEMP="$work" \
    GITHUB_OUTPUT="$work/out" GITHUB_STEP_SUMMARY="$work/summary" \
    INPUT_SIGNALS_FILE="$work/signals.json" "$@" \
    bash check.sh > "$work/log" 2>&1
  rc=$?
  count=$(sed -n 's/^count=//p' "$work/out" | tr -d '\r')
  if [ "$rc" = "$want_rc" ] && { [ "$want_count" = - ] || [ "$count" = "$want_count" ]; }; then
    pass=$((pass + 1)); echo "ok   $name"
  else
    fail=$((fail + 1)); echo "FAIL $name: exit $rc (want $want_rc), count '$count' (want $want_count)"
    sed 's/^/     /' "$work/log"
  fi
}
# expect PATTERN FILE: the last case's log or summary contains PATTERN.
expect() {
  if grep -q -- "$1" "$work/$2"; then pass=$((pass + 1))
  else fail=$((fail + 1)); echo "FAIL   expected '$1' in $2"; sed 's/^/     /' "$work/$2"; fi
}
ids() { sed -n 's/^ids=//p' "$work/out" | tr -d '\r'; }

case_ "osv, defaults" 1 1 INPUT_FINDINGS="$fx/osv.json"
[ "$(ids)" = "CVE-2021-44228" ] || { fail=$((fail + 1)); echo "FAIL   ids '$(ids)'"; }
expect "read as osv, 4 CVE or GHSA IDs" log
expect "::error title=cve.cat signal for CVE-2021-44228::CVE-2021-44228: label Widespread, in CISA KEV; risk 99; EPSS 94.5%25; used in ransomware; reported by CISA KEV, CISA SSVC, VulnCheck KEV, CIRCL honeypots. https://cve.cat/CVE-2021-44228/" log
expect "| \[CVE-2021-44228\](https://cve.cat/CVE-2021-44228/) | Widespread | 99 | 94.5% | 2021-12-10 (ransomware) | critical |" summary
expect "Data: \[cve.cat\]" summary

case_ "osv, min-rating high adds the GHSA" 1 2 INPUT_FINDINGS="$fx/osv.json" INPUT_MIN_RATING=High
[ "$(ids)" = "CVE-2021-44228 GHSA-xgmw-vgg5-rr4v" ] || { fail=$((fail + 1)); echo "FAIL   ids '$(ids)'"; }
case_ "osv, nothing found" 0 0 INPUT_FINDINGS="$fx/osv-clean.json"
expect "none match" summary
case_ "snyk, two projects; description text ignored" 1 1 INPUT_FINDINGS="$fx/snyk.json"
expect "read as snyk, 1 CVE or GHSA IDs" log
case_ "sarif, Confirmed is below the default" 0 0 INPUT_FINDINGS="$fx/results.sarif"
expect "read as sarif, 1 CVE or GHSA IDs" log
case_ "sarif, min-label confirmed" 1 1 INPUT_FINDINGS="$fx/results.sarif" INPUT_MIN_LABEL=confirmed
case_ "trivy, description text ignored" 0 0 INPUT_FINDINGS="$fx/trivy.json"
case_ "trivy, min-label reported" 1 1 INPUT_FINDINGS="$fx/trivy.json" INPUT_MIN_LABEL=reported
case_ "grype, KEV counts by default" 1 1 INPUT_FINDINGS="$fx/grype.json"
expect "in CISA KEV" log
case_ "grype, kev false" 0 0 INPUT_FINDINGS="$fx/grype.json" INPUT_KEV=false
case_ "cyclonedx" 1 1 INPUT_FINDINGS="$fx/cyclonedx.json"
expect "read as cyclonedx" log
case_ "github dependabot alerts" 1 1 INPUT_FINDINGS="$fx/github.json"
expect "read as github, 3 CVE or GHSA IDs" log
{ cat "$fx/github.json"; echo '[{"security_advisory": {"ghsa_id": "GHSA-xgmw-vgg5-rr4v", "cve_id": "CVE-2024-0001"}}]'; } > "$work/pages.json"
case_ "github alerts, two pages from gh api --paginate" 1 2 INPUT_FINDINGS="$work/pages.json"
expect "read as github, 5 CVE or GHSA IDs" log
: > "$work/empty.json"
case_ "empty findings file" 0 0 INPUT_FINDINGS="$work/empty.json"
expect "0 CVE or GHSA IDs" log
case_ "ids, explicit" 1 2 INPUT_FINDINGS="$fx/ids.txt" INPUT_FORMAT=ids INPUT_MIN_LABEL=confirmed INPUT_MIN_RATING=high
case_ "ids, detected from plain text" 1 2 INPUT_FINDINGS="$fx/ids.txt" INPUT_MIN_LABEL=confirmed INPUT_MIN_RATING=high
expect "read as ids, 2 CVE or GHSA IDs" log
case_ "unrecognised JSON warns and matches anything" 1 1 INPUT_FINDINGS="$fx/unknown.json"
expect "::warning title=Signals by cve.cat::Did not recognise" log
case_ "mode warn" 0 1 INPUT_FINDINGS="$fx/osv.json" INPUT_MODE=warn
expect "::warning title=cve.cat signal for CVE-2021-44228" log
case_ "several files, a glob and a spaced path" 1 4 INPUT_FINDINGS="$fx/osv.json
  $fx/sn*.json
$fx/dir with space/osv.json
$fx/grype.json" INPUT_MIN_RATING=high
case_ "label none, kev only" 1 1 INPUT_FINDINGS="$fx/osv.json $fx/snyk.json" INPUT_MIN_LABEL=none 2>/dev/null
case_ "missing findings file" 2 - INPUT_FINDINGS="$fx/nope.json"
expect "cannot read findings file" log
case_ "no findings given" 2 - INPUT_FINDINGS=""
case_ "bad min-label" 2 - INPUT_FINDINGS="$fx/osv.json" INPUT_MIN_LABEL=bogus
expect "min-label must be" log
case_ "bad format" 2 - INPUT_FINDINGS="$fx/osv.json" INPUT_FORMAT=xml
case_ "format mismatch on plain text" 2 - INPUT_FINDINGS="$fx/ids.txt" INPUT_FORMAT=osv
case_ "signals unavailable, warn" 0 0 INPUT_FINDINGS="$fx/osv.json" INPUT_SIGNALS_FILE="$work/none.json"
expect "::warning title=cve.cat signals unavailable" log
case_ "signals unavailable, fail" 3 0 INPUT_FINDINGS="$fx/osv.json" INPUT_SIGNALS_FILE="$work/none.json" INPUT_ON_UNAVAILABLE=fail
case_ "signals not an index" 0 0 INPUT_FINDINGS="$fx/osv.json" INPUT_SIGNALS_FILE="$fx/osv.json"
expect "is not a version 1 signals index" log
case_ "stale index warns but runs" 1 1 INPUT_FINDINGS="$fx/osv.json" INPUT_SIGNALS_FILE="$work/stale.json"
expect "::warning title=cve.cat signals are stale" log

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
