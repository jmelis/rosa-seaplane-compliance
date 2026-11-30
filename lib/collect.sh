# Shared helpers for single-target collectors.
RSC_LIB_DIR="${RSC_ROOT}/lib"

# The repository's default branch, unless RSC_BASE_REF pins one.
rsc_default_branch() {
  if [[ -n "${RSC_BASE_REF:-}" ]]; then echo "${RSC_BASE_REF}"; else gh api "repos/$1" --jq .default_branch; fi
}

# The UTC day an EVENT collector covers (see day_window.py): RSC_DATE, default yesterday.
# Sets DAY_DATE, DAY_START, DAY_END (half-open) and DAY_BACKFILL (true/false), or exits
# non-zero with the reason. State collectors never call this: they judge the present.
rsc_day_window() {
  local day
  day="$(python3 "${RSC_LIB_DIR}/day_window.py")" || return 1
  DAY_DATE="$(jq -r .covers_date <<<"${day}")"
  DAY_START="$(jq -r .start <<<"${day}")"
  DAY_END="$(jq -r .end <<<"${day}")"
  DAY_BACKFILL="$(jq -r .backfill <<<"${day}")"
}

# Run a command, retrying a few times: GitHub's API returns transient 5xx
# (e.g. HTTP 502/504) on heavy GraphQL queries, and sometimes a truncated
# response ("unexpected end of JSON input") or a dropped connection. Anything else,
# 4xx included, fails at once.
rsc_retry() {
  local attempt out rc=0 errf
  errf="$(mktemp)"
  for attempt in 1 2 3; do
    # Capture the status on the same line: `rc=$?` after an `if` reads 0.
    out="$("$@" 2>"${errf}")" && { rm -f "${errf}"; printf '%s' "${out}"; return 0; }
    rc=$?
    grep -q -E 'HTTP 5[0-9][0-9]|unexpected end of JSON input|unexpected EOF|connection reset|i/o timeout|TLS handshake timeout' "${errf}" || break
    sleep $((attempt * 2))
  done
  cat "${errf}" >&2
  rm -f "${errf}"
  return "${rc}"
}

# Prow's Tide merge requirements for a repository, normalized (see
# prow_tide_gate.py), read from the Prow config repo (openshift/release).
# A missing config file means "no Tide gate"; any other failure (auth, rate
# limit, 5xx) is an error, never "no gate".
RSC_PROW_CONFIG_REPO="${RSC_PROW_CONFIG_REPO:-openshift/release}"
RSC_PROW_CONFIG_DIR="${RSC_PROW_CONFIG_DIR:-core-services/prow/02_config}"

rsc_prow_config_file() {
  local path="$1" errf out
  errf="$(mktemp)"
  if out="$(rsc_retry gh api "repos/${RSC_PROW_CONFIG_REPO}/contents/${path}" -H 'Accept: application/vnd.github.raw' 2>"${errf}")"; then
    printf '%s' "${out}"
  elif grep -q "HTTP 404" "${errf}"; then
    :
  else
    cat "${errf}" >&2; rm -f "${errf}"; return 1
  fi
  rm -f "${errf}"
}

rsc_tide_gate() {
  local repo="$1" branch="$2" owner="${1%%/*}" name="${1##*/}" tmp files=() cfg path gate
  tmp="$(mktemp -d)"
  for path in "${RSC_PROW_CONFIG_DIR}/${owner}/${name}/_prowconfig.yaml" "${RSC_PROW_CONFIG_DIR}/${owner}/_prowconfig.yaml"; do
    cfg="$(rsc_prow_config_file "${path}")" || { rm -rf "${tmp}"; return 1; }
    if [[ -n "${cfg}" ]]; then
      printf '%s\n' "${cfg}" >"${tmp}/${#files[@]}.yaml"
      files+=("${tmp}/${#files[@]}.yaml")
    fi
  done
  gate="$(python3 "${RSC_LIB_DIR}/prow_tide_gate.py" "${repo}" "${branch}" "${files[@]}")" || { rm -rf "${tmp}"; return 1; }
  rm -rf "${tmp}"
  printf '%s' "${gate}"
}

# The status check contexts a repository's branch protection REQUIRES on a branch,
# as JSON: {"protected": bool, "contexts": [sorted unique names]}. Both the classic
# `contexts` list and the newer `checks[].context` entries are read.
# "Branch not protected" (404) is not an error: it means no required checks (AR01
# is the check that reports the missing protection). Any other failure (auth, rate
# limit, 5xx, unknown repository) is an error, never "no required checks".
rsc_required_checks() {
  local repo="$1" branch="$2" raw errf
  errf="$(mktemp)"
  if raw="$(rsc_retry gh api "repos/${repo}/branches/${branch}/protection" 2>"${errf}")"; then
    rm -f "${errf}"
    jq -c '{protected: true,
            contexts: ([(.required_status_checks.contexts // [])[],
                        ((.required_status_checks.checks // [])[] | .context)] | unique)}' <<<"${raw}"
  elif grep -q "Branch not protected" "${errf}"; then
    rm -f "${errf}"
    printf '%s' '{"protected":false,"contexts":[]}'
  else
    cat "${errf}" >&2
    rm -f "${errf}"
    return 1
  fi
}
