#!/usr/bin/env bash
# Signals by cve.cat: join a scanner's findings to the cve.cat signals index
# and report (or fail on) dependencies with vulnerabilities exploited now.
#
# Runs as the single step of action.yml. Every input arrives in an INPUT_*
# environment variable, never spliced into the script, so a crafted input
# cannot run code. Works with bash 3.2 (macOS), Git Bash (Windows) and jq 1.6+.
#
# Exit codes: 0 no match (or mode warn), 1 match in mode fail,
# 2 bad input or unreadable findings, 3 signals index unavailable with
# on-unavailable fail.
set -euo pipefail

VERSION="1.0.0"
UA="cvecat-signals-action/$VERSION (+https://github.com/cve-cat/signals-action)"
SITE="https://cve.cat"

findings_in="${INPUT_FINDINGS:-}"
format="${INPUT_FORMAT:-auto}"
min_label="${INPUT_MIN_LABEL:-active}"
kev="${INPUT_KEV:-true}"
min_rating="${INPUT_MIN_RATING:-none}"
mode="${INPUT_MODE:-fail}"
signals_url="${INPUT_SIGNALS_URL:-$SITE/v1/signals.json}"
signals_file="${INPUT_SIGNALS_FILE:-}"
on_unavailable="${INPUT_ON_UNAVAILABLE:-warn}"
max_age="${INPUT_MAX_AGE_HOURS:-48}"

tmp="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/cvecat-signals.$$"
mkdir -p "$tmp"
report="$tmp/report.json"
out="${GITHUB_OUTPUT:-/dev/null}"
summary="${GITHUB_STEP_SUMMARY:-/dev/null}"

lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }
# jq on Windows may end lines with CR; strip it from anything read back.
jqr() { jq "$@" | tr -d '\r'; }
# Workflow-command escaping: data (%, CR, LF) and properties (also : and ,).
esc_data() { printf '%s' "$1" | sed -e 's/%/%25/g' | awk 'BEGIN{ORS="%0A"} {print}' | sed -e 's/%0A$//'; }
esc_prop() { esc_data "$1" | sed -e 's/:/%3A/g' -e 's/,/%2C/g'; }
annotate() { # level title message
  printf '::%s title=%s::%s\n' "$1" "$(esc_prop "$2")" "$(esc_data "$3")"
}
bad_input() { annotate error "Signals by cve.cat" "$1"; exit 2; }

set_outputs() { # count ids
  {
    echo "count=$1"
    echo "ids=$2"
    echo "report=$report"
  } >> "$out"
}

# --- Validate inputs ------------------------------------------------------
format=$(lower "$format"); min_label=$(lower "$min_label")
min_rating=$(lower "$min_rating"); mode=$(lower "$mode")
kev=$(lower "$kev"); on_unavailable=$(lower "$on_unavailable")
case "$format" in auto|osv|snyk|sarif|trivy|grype|cyclonedx|github|ids) ;;
  *) bad_input "format must be auto, osv, snyk, sarif, trivy, grype, cyclonedx, github or ids, not '$format'";; esac
case "$min_label" in reported|confirmed|active|widespread|none) ;;
  *) bad_input "min-label must be reported, confirmed, active, widespread or none, not '$min_label'";; esac
case "$min_rating" in low|medium|high|critical|none) ;;
  *) bad_input "min-rating must be low, medium, high, critical or none, not '$min_rating'";; esac
case "$kev" in true|false) ;; *) bad_input "kev must be true or false, not '$kev'";; esac
case "$mode" in fail|warn) ;; *) bad_input "mode must be fail or warn, not '$mode'";; esac
case "$on_unavailable" in fail|warn) ;;
  *) bad_input "on-unavailable must be fail or warn, not '$on_unavailable'";; esac
case "$max_age" in ''|*[!0-9]*) bad_input "max-age-hours must be a whole number, not '$max_age'";; esac
command -v jq >/dev/null 2>&1 || bad_input "jq is not installed on this runner"
[ -n "$findings_in" ] || bad_input "findings is required: the path to your scanner's output"

# --- Collect IDs from the findings ----------------------------------------
# Every format is reduced to a list of strings; the CVE and GHSA IDs found in
# them are normalized (CVE upper case, GHSA with a lower-case body).
read -r -d '' JQ_IDS <<'EOF' || true
def norm: if test("^cve"; "i") then ascii_upcase else "GHSA" + (.[4:] | ascii_downcase) end;
def ids_in: [match("\\b(CVE-[0-9]{4}-[0-9]{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3})\\b"; "gi").string | norm];
def strings: map(select(type == "string"));
def detect:
  if type == "object" and has("runs") then "sarif"
  elif type == "object" and .bomFormat == "CycloneDX" then "cyclonedx"
  elif type == "object" and (.results | type) == "array" and any(.results[]?; has("packages")) then "osv"
  elif type == "object" and (has("Results") or has("ArtifactName")) then "trivy"
  elif type == "object" and has("matches") then "grype"
  elif type == "object" and has("vulnerabilities") then "snyk"
  elif type == "array" and any(.[]?; type == "object" and has("vulnerabilities")) then "snyk"
  elif type == "array" and any(.[]?; type == "object" and has("security_advisory")) then "github"
  elif type == "array" and length == 0 then "empty"
  else "unknown" end;
def extract($f):
  if $f == "osv" then [.results[]?.packages[]?.vulnerabilities[]? | .id, (.aliases // [])[]]
  elif $f == "snyk" then [(if type == "array" then .[] else . end) | .vulnerabilities[]?
      | .id, ((.identifiers // {}) | (.CVE // [])[], (.GHSA // [])[])]
  elif $f == "sarif" then [.runs[]? | (.tool.driver.rules // []) as $rules | .results[]?
      | .ruleId, .message.text,
        ((if .ruleIndex != null then $rules[.ruleIndex] else empty end),
         (.ruleId as $r | $rules[]? | select(.id == $r))
         | .id, .name, .shortDescription.text, ((.properties // {}) | tostring))]
  elif $f == "trivy" then [.Results[]?.Vulnerabilities[]?.VulnerabilityID]
  elif $f == "grype" then [.matches[]? | .vulnerability.id, (.relatedVulnerabilities[]?.id)]
  elif $f == "cyclonedx" then [.vulnerabilities[]? | .id, (.references[]?.id)]
  elif $f == "github" then [.[]? | .security_advisory | .cve_id, .ghsa_id]
  elif $f == "empty" then []
  else [tostring] end
  | strings | map(ids_in[]) | unique;
# JSON input is slurped, so files with several documents (gh api --paginate)
# work; each document is read on its own and the IDs are merged.
(if $raw then [.] else . end)
| [.[] | (if $want == "auto" then detect else $want end) as $f | {format: $f, ids: extract($f)}]
| {format: (map(.format) | unique | join(",") | if . == "" then "empty" else . end),
   ids: (map(.ids) | add // [] | unique)}
EOF

all_ids="$tmp/ids.json"
echo '[]' > "$all_ids"
matched=0
# Paths are separated by new lines; each may be a glob.
while IFS= read -r line || [ -n "$line" ]; do
  line=$(printf '%s' "$line" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
  [ -n "$line" ] || continue
  # A path that exists is taken as it is (spaces and all); anything else is
  # expanded as a glob, and an unmatched pattern stays as itself and fails.
  # shellcheck disable=SC2086  # the glob is meant to expand
  if [ -e "$line" ]; then set -- "$line"; else set -- $line; fi
  for f in "$@"; do
    matched=$((matched + 1))
    [ -r "$f" ] || bad_input "cannot read findings file '$f'"
    if [ "$format" = ids ]; then
      got=$(jqr -c -R -s --arg want ids --argjson raw true "$JQ_IDS" "$f")
    elif jq -e -s 'length > 0' "$f" >/dev/null 2>&1; then
      got=$(jqr -c -s --arg want "$format" --argjson raw false "$JQ_IDS" "$f")
    elif [ "$format" = auto ]; then
      got=$(jqr -c -R -s --arg want ids --argjson raw true "$JQ_IDS" "$f")
    else
      bad_input "'$f' is not JSON, but format is $format"
    fi
    used=$(printf '%s' "$got" | jqr -r .format)
    n=$(printf '%s' "$got" | jqr '.ids | length')
    echo "$f: read as $used, $n CVE or GHSA IDs"
    case ",$used," in *,unknown,*)
      annotate warning "Signals by cve.cat" "Did not recognise the format of $f, so every CVE and GHSA ID in it counts, including any mentioned only in descriptions. Set format to be exact.";;
    esac
    # shellcheck disable=SC2016  # $prev is a jq variable
    printf '%s' "$got" | jqr -c --slurpfile prev "$all_ids" '$prev[0] + .ids | unique' > "$all_ids.new"
    mv "$all_ids.new" "$all_ids"
  done
done <<EOF
$findings_in
EOF
[ "$matched" -gt 0 ] || bad_input "findings named no files"
id_count=$(jqr length "$all_ids")

# --- Get the signals index ------------------------------------------------
unavailable() {
  ulevel=warning
  if [ "$on_unavailable" = fail ]; then ulevel=error; fi
  annotate "$ulevel" "cve.cat signals unavailable" "$1 The check did not run."
  {
    echo "### Signals by cve.cat"
    echo
    echo "The check did not run: $1"
  } >> "$summary"
  echo '{"hits":[],"unavailable":true}' > "$report"
  set_outputs 0 ""
  if [ "$on_unavailable" = fail ]; then exit 3; fi
  exit 0
}

signals="$tmp/signals.json"
if [ -n "$signals_file" ]; then
  [ -r "$signals_file" ] || unavailable "Cannot read signals-file '$signals_file'."
  cp "$signals_file" "$signals"
  source_name="$signals_file"
else
  if ! curl -fsS --compressed --retry 3 --retry-delay 5 --connect-timeout 20 -m 120 \
      -A "$UA" -o "$signals" "$signals_url"; then
    unavailable "Could not download $signals_url."
  fi
  source_name="$signals_url"
fi
jq -e '.schema_version == 1 and (.signals | type) == "array" and (.generated_at | type) == "string"' \
  "$signals" >/dev/null 2>&1 || unavailable "$source_name is not a version 1 signals index."

age_h=$(jqr -r '((now - (.generated_at | sub("\\.[0-9]+"; "") | fromdateiso8601)) / 3600) | floor' "$signals")
generated=$(jqr -r .generated_at "$signals")
if [ "$age_h" -gt "$max_age" ]; then
  annotate warning "cve.cat signals are stale" "The signals index was built $age_h hours ago ($generated), more than max-age-hours ($max_age). Results may miss recent exploitation."
fi

# --- Match ----------------------------------------------------------------
read -r -d '' JQ_MATCH <<'EOF' || true
def rank($t): (. // "") as $k | $t | .[$k] // 0;
def lrank: rank({"Reported":1,"Confirmed":2,"Active":3,"Widespread":4});
def rrank: rank({"low":1,"medium":2,"high":3,"critical":4});
($min_label | rank({"reported":1,"confirmed":2,"active":3,"widespread":4}) | if . == 0 then 99 else . end) as $ml
| ($min_rating | rank({"low":1,"medium":2,"high":3,"critical":4}) | if . == 0 then 99 else . end) as $mr
| ($ids[0] | map({(.): true}) | add // {}) as $found
| {
    signals_generated_at: .generated_at,
    checked: ($ids[0] | length),
    criteria: {min_label: $min_label, kev: ($kev == "true"), min_rating: $min_rating},
    hits: [.signals[] | select($found[.id])
      | . + {reasons: [
          (if (.label | lrank) >= $ml then "label " + .label else empty end),
          (if $kev == "true" and .kev_added then "in CISA KEV" else empty end),
          (if (.rating | rrank) >= $mr then "rated " + .rating else empty end)
        ], url: ($site + "/" + .id + "/")}
      | select(.reasons | length > 0)]
      | sort_by(-(.label | lrank), (if .kev_added then 0 else 1 end), -(.risk // 0), .id)
  }
EOF
jqr --slurpfile ids "$all_ids" --arg min_label "$min_label" --arg kev "$kev" \
  --arg min_rating "$min_rating" --arg site "$SITE" "$JQ_MATCH" "$signals" > "$report"

hits=$(jqr '.hits | length' "$report")
ids=$(jqr -r '[.hits[].id] | join(" ")' "$report")
set_outputs "$hits" "$ids"

# --- Report ---------------------------------------------------------------
read -r -d '' JQ_LINES <<'EOF' || true
def who: . as $k | {"cisa_kev":"CISA KEV","cisa_ssvc":"CISA SSVC","eu_kev":"EU KEV (ENISA)",
  "vulncheck_kev":"VulnCheck KEV","honeypots":"CIRCL honeypots"} | .[$k] // $k;
.hits[] | [.id,
  ([(.reasons | join(", ")),
    (if .risk != null then "risk \(.risk)" else empty end),
    (if .epss != null then "EPSS \(.epss * 1000 | round / 10)%" else empty end),
    (if .ransomware then "used in ransomware" else empty end),
    (if (.exploited_by // []) | length > 0 then "reported by " + ((.exploited_by | map(who)) | join(", ")) else empty end)]
   | join("; ")),
  .url] | @tsv
EOF
read -r -d '' JQ_SUMMARY <<'EOF' || true
def who: . as $k | {"cisa_kev":"CISA KEV","cisa_ssvc":"CISA SSVC","eu_kev":"EU KEV (ENISA)",
  "vulncheck_kev":"VulnCheck KEV","honeypots":"CIRCL honeypots"} | .[$k] // $k;
def cell: tostring | gsub("\\|"; "\\|");
"| ID | Exploitation | Risk | EPSS | CISA KEV | cve.cat rating | Reported by |",
"|---|---|---|---|---|---|---|",
(.hits[] | "| [\(.id)](\(.url)) | \(.label // "-") | \(.risk // "-") | \(if .epss != null then "\(.epss * 1000 | round / 10)%" else "-" end) | \(.kev_added // "-")\(if .ransomware then " (ransomware)" else "" end) | \(.rating // "-") | \((.exploited_by // []) | map(who) | join(", ") | if . == "" then "-" else . end | cell) |")
EOF

level=error; [ "$mode" = warn ] && level=warning
crit="label $min_label or above"
[ "$min_label" = none ] && crit="no label threshold"
[ "$kev" = true ] && crit="$crit, or in CISA KEV"
[ "$min_rating" != none ] && crit="$crit, or rated $min_rating or above by cve.cat"

{
  echo "### Signals by cve.cat"
  echo
} >> "$summary"

if [ "$hits" -eq 0 ]; then
  echo "Checked $id_count IDs against the cve.cat signals index ($generated): none match ($crit)."
  {
    echo "Checked $id_count CVE and GHSA IDs from your findings: none match ($crit)."
  } >> "$summary"
else
  echo "$hits of $id_count IDs match ($crit):"
  jqr -r "$JQ_LINES" "$report" | while IFS="$(printf '\t')" read -r id detail url; do
    printf '  %s  %s  %s\n' "$id" "$detail" "$url"
    annotate "$level" "cve.cat signal for $id" "$id: $detail. $url"
  done
  {
    echo "**$hits of $id_count** CVE and GHSA IDs from your findings match ($crit)."
    echo
    jqr -r "$JQ_SUMMARY" "$report"
  } >> "$summary"
fi
{
  echo
  echo "Data: [cve.cat](https://cve.cat/) signals index, built $generated ([terms](https://cve.cat/terms/#license)). Signals by cve.cat $VERSION."
} >> "$summary"

if [ "$hits" -gt 0 ] && [ "$mode" = fail ]; then
  exit 1
fi
exit 0
